pub mod common;
pub mod error_type;

pub mod port_scan {
    use std::{
        io::ErrorKind::ConnectionRefused,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize},
        },
        time::{Duration, Instant},
    };

    use dashmap::DashMap;

    use futures::{StreamExt, stream};
    use indicatif::{ProgressBar, ProgressStyle};
    use pnet::{
        datalink::{self, Config, DataLinkReceiver, DataLinkSender},
        packet::{
            MutablePacket, Packet,
            ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket},
            ip::IpNextHeaderProtocols,
            ipv4::{Ipv4Packet, MutableIpv4Packet, checksum},
            ipv6::{Ipv6Packet, MutableIpv6Packet},
            tcp::{MutableTcpPacket, TcpFlags, TcpPacket},
        },
        util::MacAddr,
    };
    use tokio::sync::{mpsc, oneshot};
    use tracing::{debug, error, info, trace, warn};

    use crate::error_type::PortEngineError;

    #[derive(Debug, Clone)]
    pub enum PortStatus {
        Open,       // TCP 获得 SYN+ACK
        Closed,     // UDP  获得 ICMP ; TCP  获得 RST
        Filtered,   // TCP :  超时 或者 icmp 错误  type3 code 1/2/9/10/13
        OpenFilted, // UDP  超时
    }

    #[derive(Debug)]
    pub enum ScanMode {
        Syn,
        Connect,
    }

    #[derive(Debug, Clone)]
    pub enum Protocol {
        Udp,
        Tcp,
    }

    // WARNING 这里真的需要 记录 src 的 ip port 吗? 我感觉没啥用
    #[derive(Hash, PartialEq, Eq, Clone, Debug)]
    struct DashKey {
        dst_ip: IpAddr,
        dst_port: u16,
    }

    struct DashValue {
        sender: oneshot::Sender<PortStatus>,
    }

    #[derive(Debug, Clone)]
    pub enum ScanResult {
        Succ(IpAddr, u16, Protocol, Duration),
        Fail(IpAddr, u16, PortStatus),
    }
    /// 扫描引擎的并发限制，表示同时处理的 IP 扫描任务数上限。
    const IP_SCAN_CONCURRENCY: usize = 10_000;

    // TODO  这里存在一个隐患, 需要后期做更多的 优化
    //  原因: 1.  网卡只能绑定一个.
    //       2.  考虑采用消息队列.
    /// 端口扫描引擎配置
    pub struct PortEngine {
        /// 需要扫描的目标 IP 地址列表（支持 IPv4 和 IPv6 混合）
        ips: Vec<IpAddr>,
        /// 需要扫描的目标端口列表（1-65535）
        ports: Arc<Vec<u16>>,
        /// 扫描模式：SYN（半开）或 Connect（全连接）
        scan_mode: ScanMode,

        // ==================
        // 原始任务信息
        // ==================
        /// 本机网络接口的 MAC 地址（用于构造链路层帧）
        mac_interface: MacAddr,
        /// 本机网络接口的 IP 地址对，分别对应 IPv4 和 IPv6。
        /// 若无对应版本地址，则使用 `0.0.0.0` 或 `::` 占位。
        ipv4_interface: Ipv4Addr,
        ipv6_interface: Ipv6Addr,

        /// 网关的 mac 地址.
        mac_getway: MacAddr,

        //TODO  :  connect Mode 下仍会 获取网卡的 channel
        //       1. 从 new 构建  去 套上Option  作为处理 .
        tx: Arc<Mutex<Box<dyn DataLinkSender>>>,
        rx: Option<Box<dyn DataLinkReceiver>>,
    }

    // 怎么构造结构体呢?  这个任务是从 proto 拿来的 , 感觉还是有点困难 .
    impl PortEngine {
        // ERROR  这里需要插入一个  task 结构, 可能是从 proto 中的 task  subbmit 进行拆分构造 . 暂时这里不管.
        pub fn new(task: (Vec<IpAddr>, Vec<u16>, ScanMode)) -> Result<Self, PortEngineError> {
            let interface = netdev::get_default_interface()
                .map_err(|_| PortEngineError::DefaultInterfaceMissing)?;
            let getway = interface
                .gateway
                .ok_or(PortEngineError::DefaultGatewayMissing)?;
            let mac_getway = getway.mac_addr.octets().into();
            let mac_interface = interface
                .mac_addr
                .ok_or(PortEngineError::SrcMacMissing)?
                .octets()
                .into();

            let ip_v4 = interface.ipv4[0].addr();
            let ip_v6 = interface.ipv6[0].addr();

            let iface_name = interface.name;

            // 这里的 unwrap 是因为 前面已经存在过了 错误 内容,  不需要管着内容.
            let pnet_iface = datalink::interfaces()
                .into_iter()
                .find(|iface| iface.name == iface_name)
                .unwrap();

            let (tx, rx) = match datalink::channel(&pnet_iface, Config::default()) {
                Ok(datalink::Channel::Ethernet(tx, rx)) => (tx, rx),
                Ok(_) => return Err(PortEngineError::UnsupportedChannel),
                Err(e) => return Err(PortEngineError::ChannelCreation(e.to_string())),
            };

            if task.0.is_empty() {
                return Err(PortEngineError::IpsEmpty);
            }
            if task.1.is_empty() {
                return Err(PortEngineError::PortEmpty);
            }

            Ok(PortEngine {
                ips: task.0,
                ports: task.1.into(),
                scan_mode: task.2,
                mac_interface,
                ipv4_interface: ip_v4,
                ipv6_interface: ip_v6,
                mac_getway,
                tx: Arc::new(Mutex::new(tx)),
                rx: Some(rx),
            })
        }
        fn syn(
            getway_mac: MacAddr,
            src_mac: MacAddr,
            src_ip_v4: Ipv4Addr,
            src_ip_v6: Ipv6Addr,
            dst_ip: IpAddr,
            port: u16,
        ) -> Vec<u8> {
            match dst_ip {
                IpAddr::V4(ipv4_addr) => {
                    debug!("🟢 构造 IPv4 SYN 包");
                    debug!("   源 MAC: {}, 网关 MAC: {}", src_mac, getway_mac);
                    debug!(
                        "   源 IP: {}, 目标 IP: {}, 目标端口: {}",
                        src_ip_v4, ipv4_addr, port
                    );
                    let mut buf = [0u8; 54];
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut ether = MutableEthernetPacket::new(&mut buf).unwrap();
                    ether.set_ethertype(EtherTypes::Ipv4);
                    ether.set_source(src_mac);
                    ether.set_destination(getway_mac);

                    let ip_payload = ether.payload_mut();
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut ip = MutableIpv4Packet::new(ip_payload).unwrap();
                    ip.set_version(4);
                    ip.set_header_length(5); // 20 字节
                    ip.set_total_length(40); // IP 头 + TCP 头 = 20+20
                    ip.set_dscp(0);
                    ip.set_ecn(0);
                    ip.set_identification(rand::random());
                    // WARNING flags 我看不懂
                    ip.set_flags(0);
                    ip.set_fragment_offset(0);
                    ip.set_ttl(64);
                    ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
                    ip.set_source(src_ip_v4);
                    ip.set_destination(ipv4_addr);
                    ip.set_checksum(checksum(&ip.to_immutable()));

                    let tcp_payload = ip.payload_mut();
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut tcp = MutableTcpPacket::new(tcp_payload).unwrap();
                    tcp.set_source(rand::random_range(1024..=65535));
                    tcp.set_destination(port);
                    tcp.set_sequence(rand::random());
                    tcp.set_acknowledgement(0);
                    tcp.set_data_offset(5);
                    tcp.set_reserved(0);
                    tcp.set_flags(TcpFlags::SYN);
                    // WARNING 这个值应该想一下怎么设置比较好
                    tcp.set_window(65535);
                    tcp.set_urgent_ptr(0);
                    tcp.set_options(&[]);
                    tcp.set_payload(&[]);
                    tcp.set_checksum(pnet::packet::tcp::ipv4_checksum(
                        &tcp.to_immutable(),
                        &src_ip_v4,
                        &ipv4_addr,
                    ));

                    debug!("✅ IPv4 SYN 包构造完成，大小: {} 字节", buf.len());
                    buf.to_vec()
                }
                IpAddr::V6(ipv6_addr) => {
                    debug!("🟣 构造 IPv6 SYN 包");
                    debug!("   源 MAC: {}, 网关 MAC: {}", src_mac, getway_mac);
                    debug!(
                        "   源 IPv6: {}, 目标 IPv6: {}, 目标端口: {}",
                        src_ip_v6, ipv6_addr, port
                    );
                    let mut buf = [0u8; 74];
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut ether = MutableEthernetPacket::new(&mut buf).unwrap();
                    ether.set_ethertype(EtherTypes::Ipv6);
                    ether.set_source(src_mac);
                    ether.set_destination(getway_mac);

                    let ip_payload = ether.payload_mut();
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut ip = MutableIpv6Packet::new(ip_payload).unwrap();
                    ip.set_version(6);
                    ip.set_traffic_class(0);
                    ip.set_flow_label(0);
                    ip.set_next_header(IpNextHeaderProtocols::Tcp);
                    ip.set_payload_length(20);
                    ip.set_hop_limit(64);
                    ip.set_source(src_ip_v6);
                    ip.set_destination(ipv6_addr);

                    let tcp_payload = ip.payload_mut();
                    // WARNING 这里是构造 无 option 的最简 syn , 所有的内容需要计算好 , 所以 直接 unwrap
                    let mut tcp = MutableTcpPacket::new(tcp_payload).unwrap();
                    tcp.set_source(rand::random_range(1024..=65535));
                    tcp.set_destination(port);
                    tcp.set_sequence(rand::random());
                    tcp.set_acknowledgement(0);
                    tcp.set_data_offset(5);
                    tcp.set_reserved(0);
                    tcp.set_flags(TcpFlags::SYN);
                    // WARNING 这个值应该想一下怎么设置比较好
                    tcp.set_window(65535);
                    tcp.set_urgent_ptr(0);
                    tcp.set_options(&[]);
                    tcp.set_payload(&[]);
                    tcp.set_checksum(pnet::packet::tcp::ipv6_checksum(
                        &tcp.to_immutable(),
                        &src_ip_v6,
                        &ipv6_addr,
                    ));

                    debug!("✅ IPv6 SYN 包构造完成，大小: {} 字节", buf.len());
                    buf.to_vec()
                }
            }
        }
        pub async fn syn_scan(&mut self) -> Result<Vec<ScanResult>, PortEngineError> {
            info!(
                "🚀 开始 SYN 扫描：{} 个目标 IP，{} 个端口",
                self.ips.len(),
                self.ports.len()
            );
            let (result_tx, mut result_rx) = mpsc::unbounded_channel();

            let pending: Arc<DashMap<DashKey, DashValue>> = Arc::new(DashMap::new());
            let rx = self.rx.take().unwrap();
            let pending_clone = pending.clone();

            let stop_flag = Arc::new(AtomicBool::new(true));
            let stop_flag_clone = stop_flag.clone();
            let local_ipv4 = self.ipv4_interface;
            let local_ipv6 = self.ipv6_interface;

            // =================================================================================================================
            // 添加 debug 用的并发量监测
            #[cfg(feature = "debug")]
            let active_tasks = Arc::new(AtomicUsize::new(0));
            // =================================================================================================================

            // ============================================================================================================
            //                                          进度条内容
            // ============================================================================================================

            let total = self.ips.len() * self.ports.len();
            let bar = Arc::new(ProgressBar::new(total as u64));
            bar.set_style(
                ProgressStyle::with_template(
                    "[{elapsed_precise}] {bar:40.cyan/blue} {pos:>7}/{len:7} {msg}",
                )
                .unwrap(),
            );
            bar.set_message("扫描中...");
            let bar_clone = bar.clone();
            // ============================================================================================================
            // ============================================================================================================
            let recv_handle = tokio::task::spawn_blocking(move || {
                let mut rx = rx;
                debug!("📡 接收线程已启动，等待响应包...");

                while stop_flag_clone.load(std::sync::atomic::Ordering::Relaxed) {
                    match rx.next() {
                        Ok(packet) => {
                            if let Some((dst_ip, src_ip, dst_port, src_port, flags)) =
                                Self::parse_tcp_response_package(packet, local_ipv4, local_ipv6)
                            {
                                let key = DashKey { dst_ip, dst_port };
                                // trace!(
                                //     "📥 收到响应包：{}:{} -> {}:{} 标志=0x{:02x}",
                                //     src_ip, src_port, dst_ip, dst_port, flags
                                // );
                                trace!("📥 构造 DashKey 搜查");
                                if let Some(entry) = pending_clone.remove(&key) {
                                    trace!("✅ 匹配到 pending 条目，发送状态"); // 根据 flags 判断状态
                                    let status = if (flags & TcpFlags::SYN) != 0
                                        && (flags & TcpFlags::ACK) != 0
                                    {
                                        PortStatus::Open
                                    } else if flags & TcpFlags::RST != 0 {
                                        PortStatus::Closed
                                    } else {
                                        trace!("⚠️  未知标志组合，忽略");
                                        continue;
                                    };
                                    let _ = entry.1.sender.send(status);
                                }
                            }
                        }
                        Err(e) => {
                            error!("数据接收线程出错, {}", e);
                        }
                    }
                }
                debug!("📡 接收线程退出");
            });

            // T_O_D_O  目前子任务执行后 必须等待 90~120 秒 , 但是最后的任务 是不需要等待的.  这个可以做优化.
            let ip_tasks = stream::iter(self.ips.iter().copied())
                .map(|target_ip| {
                    let tx = self.tx.clone();
                    let pending = pending.clone();
                    let local_ipv4 = self.ipv4_interface;
                    let local_ipv6 = self.ipv6_interface;
                    let local_mac = self.mac_interface;
                    let gateway_mac = self.mac_getway;
                    let ports_clone = self.ports.clone();
                    let result_tx_clone = result_tx.clone();

                    // ============================================================================================================
                    //                                         并发量检测
                    #[cfg(feature = "debug")]
                    let active_tasks_clone = active_tasks.clone();
                    // ============================================================================================================
                    async move {
                        debug!("🔄 开始扫描目标 IP: {}", target_ip);
                        // ============================================================================================================
                        //                                         并发量检测
                        #[cfg(feature = "debug")]
                        {
                            active_tasks_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            info!(
                                "检测并发量 :  {} ",
                                active_tasks_clone.load(std::sync::atomic::Ordering::Relaxed)
                            );
                        }
                        // ============================================================================================================
                        for (index, &port) in ports_clone.iter().enumerate() {
                            debug!("  ➡️  扫描端口 {}/{}", target_ip, port);
                            // let src_port: u16 = rand::random();
                            let tx_clone = tx.clone();
                            let buf = Self::syn(
                                gateway_mac,
                                local_mac,
                                local_ipv4,
                                local_ipv6,
                                target_ip,
                                port,
                            );

                            let (resp_tx, resp_rx) = oneshot::channel();

                            let key = DashKey {
                                dst_ip: target_ip,
                                dst_port: port,
                            };
                            // 4. 注册到 pending
                            pending.insert(key.clone(), DashValue { sender: resp_tx });
                            debug!("📝 注册 pending 条目: {:?}", key);
                            tokio::task::spawn_blocking(move || {
                                // WARNING 这里我不确定 能不能直接 unwrap
                                let mut guard = tx_clone.lock().unwrap();
                                if let None = guard.send_to(buf.as_slice(), None) {
                                    warn!("❌ 发送包失败");
                                } else {
                                    debug!("📤 发送包成功，端口 {}", port);
                                }
                            })
                            .await
                            .unwrap();
                            let send_at = Instant::now();

                            let timeout_duration = Duration::from_secs(5);
                            let result = tokio::time::timeout(timeout_duration, resp_rx).await;

                            let status = match result {
                                Ok(Ok(status)) => {
                                    debug!("✅ 端口 {} 收到有效响应，状态: {:?}", port, status);
                                    status
                                }
                                Ok(Err(_)) => {
                                    warn!("⚠️  oneshot 接收端错误（可能被丢弃），端口 {}", port);
                                    PortStatus::Filtered
                                }
                                Err(_) => {
                                    debug!("⏰ 端口 {} 超时（5秒），标记为 Filtered", port);
                                    pending.remove(&key); // 清理残留
                                    PortStatus::Filtered
                                }
                            };
                            let elapsed = send_at.elapsed();

                            let scan_result = match status {
                                PortStatus::Open => {
                                    ScanResult::Succ(target_ip, port, Protocol::Tcp, elapsed)
                                }

                                _ => ScanResult::Fail(target_ip, port, status),
                            };
                            // TODO : 这里的发送结果 , 需要先 向 嗅探目标发送一个 RST 包 , 以便 关闭半开连接.  否则会出现 端口被占用的情况.
                            debug!("📨 发送扫描结果: {:?}", scan_result);
                            let _ = result_tx_clone.send(scan_result);

                            if index < ports_clone.len() - 1 {
                                let delay = rand::random_range(90..=120);
                                debug!("⏳ 端口 {} 扫描完成，延迟 {} 秒再继续", port, delay);
                                tokio::time::sleep(Duration::from_secs(delay)).await;
                            }
                        }

                        // ============================================================================================================
                        //                                         并发量检测
                        #[cfg(feature = "debug")]
                        active_tasks_clone.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        // ============================================================================================================
                        debug!("✅ 目标 IP {} 扫描完成", target_ip);
                    }
                })
                .buffer_unordered(IP_SCAN_CONCURRENCY);

            // let total_expected = self.ips.len() * self.ports.len();

            let results_handle = tokio::spawn(async move {
                let mut results = Vec::new();
                while let Some(res) = result_rx.recv().await {
                    // 实时打印结果，提供即时反馈
                    debug!("📬 收集到结果: {:?}", res);
                    results.push(res);
                    bar_clone.inc(1);
                }
                debug!("📦 共收集到 {} 个结果", results.len());
                results // 所有结果
            });

            debug!("⏳ 等待所有 IP 扫描任务完成...");
            // futures::future::join_all(ip_tasks).await;
            ip_tasks.collect::<Vec<_>>().await;
            debug!("✅ 所有 IP 扫描任务已完成");

            drop(result_tx);
            debug!("📭 结果发送通道已关闭");
            // let mut results = Vec::new();
            // while let Some(res) = result_rx.recv().await {
            //     println!("{:?}", res);
            //     results.push(res);
            //     // if results.len() == total_expected {
            //     // break;
            //     // }
            // }
            let results = results_handle.await.unwrap_or_else(|_| {
                warn!("⚠️  结果收集任务失败");
                Vec::new()
            });
            debug!("🛑 尝试终止接收线程");
            stop_flag.store(false, std::sync::atomic::Ordering::Relaxed);
            debug!("🛑 已经 abort 接收线程");
            match recv_handle.await {
                Ok(()) => debug!("接收任务正常结束"),
                Err(e) => debug!("接收任务被取消或出错: {:?}", e),
            }
            // // 需要从 common crate 构造一个 packet 的发包 function 做支持 .
            // let permission = check_permission();

            // match (&self.scan_mode, permission) {
            //     (ScanMode::Syn, true) => self.do_syn_scan(),
            //     // (ScanMode::Syn, false) => self.do_connect_scan(),
            //     _ => self.do_connect_scan(),
            // }
            bar.finish_with_message("✅ 扫描完成");
            info!("✅ SYN 扫描完成，共 {} 个结果", results.len());
            Ok(results)
        }

        pub async fn connect_scan(&mut self) -> Result<Vec<ScanResult>, PortEngineError> {
            let ip_len = self.ips.len();
            let port_len = self.ports.len();
            info!(
                "🚀 开始 CONNECT 扫描：{} 个目标 IP，{} 个端口",
                ip_len, port_len
            );
            // ============================================================================================================
            //                                         并发量检测
            #[cfg(feature = "debug")]
            let active_tasks = Arc::new(AtomicUsize::new(0));
            // ============================================================================================================

            // let semaphore = Arc::new(Semaphore::new(200)); // 并发限制
            let (result_tx, mut result_rx) = mpsc::unbounded_channel();
            // let sem = semaphore.clone();
            let ip_tasks = stream::iter(self.ips.iter().copied())
                .map(|target_ip| {
                    let port_clone = self.ports.clone();
                    let tx_clone = result_tx.clone();
                    // let sem = semaphore.clone();

                    // ============================================================================================================
                    //                                         并发量检测
                    #[cfg(feature = "debug")]
                    let active_tasks_clone = active_tasks.clone();
                    // ============================================================================================================
                    async move {
                        debug!("🔄 开始扫描目标 IP: {}", target_ip);

                        // ============================================================================================================
                        //                                         并发量检测
                        #[cfg(feature = "debug")]
                        {
                            active_tasks_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            info!(
                                "检测并发量 :  {} ",
                                active_tasks_clone.load(std::sync::atomic::Ordering::Relaxed)
                            );
                        }
                        // ============================================================================================================

                        for (idx, &port) in port_clone.iter().enumerate() {
                            // let permit = sem.acquire_owned().await.unwrap();
                            debug!("  ➡️  扫描端口 {}/{}", target_ip, port);
                            let addr = SocketAddr::new(target_ip, port);
                            let start = Instant::now();
                            let result = tokio::time::timeout(
                                Duration::from_secs(5),
                                tokio::net::TcpStream::connect(addr),
                            )
                            .await;
                            let elapsed = start.elapsed();
                            let scan_result = match result {
                                Ok(Ok(_stream)) => {
                                    debug!(
                                        "  ✅ 端口 {}/{} 成功，耗时 {:?}",
                                        target_ip, port, elapsed
                                    );
                                    ScanResult::Succ(target_ip, port, Protocol::Tcp, elapsed)
                                }
                                Ok(Err(e)) if e.kind() == ConnectionRefused => {
                                    debug!(
                                        "  ❌ 端口 {}/{} 关闭 (ConnectionRefused)",
                                        target_ip, port
                                    );
                                    ScanResult::Fail(target_ip, port, PortStatus::Closed)
                                }
                                Ok(Err(e)) => {
                                    debug!("  ⚠️ 端口 {}/{} 过滤/错误: {}", target_ip, port, e);
                                    ScanResult::Fail(target_ip, port, PortStatus::Filtered)
                                }
                                Err(_) => {
                                    debug!("  ⏰ 端口 {}/{} 超时 (5s)", target_ip, port);
                                    ScanResult::Fail(target_ip, port, PortStatus::Filtered)
                                }
                            };
                            // drop(permit);
                            let _ = tx_clone.send(scan_result);

                            if idx < port_clone.len() - 1 {
                                let delay = rand::random_range(90..=120);
                                debug!("⏳ 端口 {} 扫描完成，延迟 {} 秒再继续", port, delay);
                                tokio::time::sleep(Duration::from_secs(delay)).await;
                            }
                        }

                        // ============================================================================================================
                        //                                         并发量检测
                        #[cfg(feature = "debug")]
                        active_tasks_clone.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        // ============================================================================================================

                        debug!("✅ 目标 IP {} 扫描完成", target_ip);
                    }
                })
                .buffer_unordered(IP_SCAN_CONCURRENCY);

            // 等待所有任务完成
            debug!("⏳ 等待所有 IP 扫描任务完成...");
            // futures::future::join_all(tasks).await;
            ip_tasks.collect::<Vec<_>>().await;
            debug!("✅ 所有扫描任务已完成，正在关闭发送端...");
            drop(result_tx);

            // 收集结果
            let mut results = Vec::with_capacity(ip_len * port_len);
            while let Some(result) = result_rx.recv().await {
                results.push(result);
            }
            Ok(results)
        }
        pub async fn scan(&mut self) -> Result<Vec<ScanResult>, PortEngineError> {
            match self.scan_mode {
                ScanMode::Syn => self.syn_scan().await,
                ScanMode::Connect => self.connect_scan().await,
            }
        }

        // TODO  后期考虑 简化输出内容 , 避免 无用变量输出
        fn parse_tcp_response_package(
            packet: &[u8],
            local_ipv4: Ipv4Addr,
            local_ipv6: Ipv6Addr,
        ) -> Option<(IpAddr, IpAddr, u16, u16, u8)> {
            let eth = EthernetPacket::new(packet)?;
            let ethertype = eth.get_ethertype();
            // trace!("📦 收到以太网帧，类型: {:?}", ethertype);

            match ethertype {
                EtherTypes::Ipv4 => {
                    // trace!("🔍 进入 IPv4 分支");
                    let ip_pkg = Ipv4Packet::new(eth.payload())?;
                    if ip_pkg.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
                        // trace!(
                        //     "⚠️  IPv4 上层协议不是 TCP (协议号: {:?})，忽略",
                        //     ip_pkg.get_next_level_protocol()
                        // );
                        return None;
                    }
                    let src_ip = ip_pkg.get_source();
                    let dst_ip = ip_pkg.get_destination();
                    // trace!("📤 IPv4 包：源 {} -> 目标 {}", src_ip, dst_ip);
                    // trace!("🔁 期望本地 IPv4: {}", local_ipv4);
                    if dst_ip != local_ipv4 {
                        // trace!(
                        // "❌ 目标 IPv4 地址不匹配（期望 {}, 实际 {}），丢弃",
                        // local_ipv4, dst_ip
                        // );
                        return None;
                    }
                    let tcp = TcpPacket::new(ip_pkg.payload())?;

                    Some((
                        src_ip.into(),
                        dst_ip.into(),
                        tcp.get_source(),
                        tcp.get_destination(),
                        tcp.get_flags(),
                    ))
                }

                EtherTypes::Ipv6 => {
                    // trace!("🔍 进入 IPv6 分支");
                    let ip_pkg = Ipv6Packet::new(eth.payload())?;
                    if ip_pkg.get_next_header() != IpNextHeaderProtocols::Tcp {
                        // trace!(
                        // "⚠️  IPv6 Next Header 不是 TCP (值: {:?})，忽略",
                        // ip_pkg.get_next_header()
                        // );
                        return None;
                    }
                    let src_ip = ip_pkg.get_source();
                    let dst_ip = ip_pkg.get_destination();
                    // trace!("📤 IPv6 包：源 {} -> 目标 {}", src_ip, dst_ip);
                    // trace!("🔁 期望本地 IPv6: {}", local_ipv6);
                    if dst_ip != local_ipv6 {
                        // trace!(
                        // "❌ 目标 IPv6 地址不匹配（期望 {}, 实际 {}），丢弃",
                        // local_ipv6, dst_ip
                        // );

                        return None;
                    }
                    // 注意：此处假设 IPv6 没有扩展头，TCP 紧跟在 IPv6 头之后。
                    // 如果存在扩展头，ip_pkg.payload() 将不是 TCP 数据，TcpPacket::new() 会返回 None。
                    let tcp = TcpPacket::new(ip_pkg.payload())?;

                    Some((
                        src_ip.into(),
                        dst_ip.into(),
                        tcp.get_source(),
                        tcp.get_destination(),
                        tcp.get_flags(),
                    ))
                }

                _ => {
                    trace!("⚠️  非 IP 帧（以太类型: {:?}），忽略", ethertype);
                    None
                }
            }
        }
    }

    // impl Engine for PortEngine {
    //     type OutType = ();
    //     fn name(&self) -> &'static str {
    //         "Port Scan"
    //     }

    //     fn execute(&self) -> Self::OutType {
    //         // self.update_task();
    //         unimplemented!()
    //     }

    //     fn supports() {
    //         unimplemented!()
    //     }
    // }
}

// 来源于 ebot 3.3  图 2 说明.
// trait Engine {
//     type OutType;
//     fn name(&self) -> &'static str;
//     // WARNING  该 method 的 标签需要注意. 暂时不可信赖
//     fn execute(&self) -> Self::OutType;
//     //  WARNING 这个暂时不知道是啥意思
//     fn supports();
// }
