use a::port_scan::{PortEngine, ScanMode, ScanResult};
use ipnet::IpNet;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Instant,
};
use tracing::info;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    println!("当前最大日志级别提示: {:?}", filter.max_level_hint());

    // 用这个 filter 初始化订阅者
    tracing_subscriber::fmt().with_env_filter(filter).init();

    // if !check_permission() {
    //     eprintln!("警告：SYN 扫描需要 root 权限，否则可能无法发送原始包。");
    //     exit(1);
    // }

    let ips = parse_ip_range("0.0.0.0/16")?;
    let ports = vec![53];
    let scan_mode = ScanMode::Syn;

    // // ---- 添加调试信息：打印每个目标的地址族 ----
    // for ip in &ips {
    //     match ip {
    //         IpAddr::V4(addr) => info!("目标 IPv4: {}", addr),
    //         IpAddr::V6(addr) => info!("目标 IPv6: {}", addr),
    //     }
    // }

    let time1 = Instant::now();
    let mut engine = PortEngine::new((ips.clone(), ports.clone(), scan_mode))?;
    info!("PortEngine 创建耗时: {:?}", time1.elapsed());

    // ---- 如果引擎支持获取配置，可打印超时值 ----·
    // 假设 engine 有 get_timeout() 方法（您可能需要自行添加）
    // info!("扫描超时设置: {:?}", engine.get_timeout());

    info!("⏳ 开始扫描（串行，每端口超时 5s）...");
    let time2 = Instant::now();
    let results = engine.connect_scan().await?; // 调用修正后的函数
    info!("IP 检测完成 : {:?}", time2.elapsed());
    info!(
        "每秒 IP 检测数 : {:?}",
        (results.len() as f64) / time2.elapsed().as_secs_f64()
    );

    // for result in results.clone() {
    //     match result {
    //         ScanResult::Succ(ip, port, proto, dur) => {
    //             info!("✅ 开放：{}:{} {:?} (耗时 {:?})", ip, port, proto, dur);
    //             // 也可用 debug! 打印更详细的响应信息（如 TCP 选项）
    //         }
    //         ScanResult::Fail(ip, port, status) => {
    //             warn!("❌ 关闭/过滤：{}:{} 状态={:?}", ip, port, status);
    //         }
    //     }
    // }

    let sucess_len = results
        .iter()
        .filter(|result| match result {
            ScanResult::Succ(_, _, _, _) => true,
            _ => false,
        })
        .count();
    let fail_len = results.len() - sucess_len;
    info!("✅ 扫描完成，共 {} 个结果", results.len());
    info!("       共 {} 个成功结果", sucess_len);
    info!("       共 {} 个失败结果", fail_len);

    Ok(())
}

fn parse_ip_range(range: &str) -> Result<Vec<IpAddr>, Box<dyn std::error::Error>> {
    if range.contains('/') {
        // CIDR 格式
        let net: IpNet = range.parse()?;
        // hosts() 返回该网段内所有可用主机地址（不含网络地址和广播地址）
        // 若想包含网络和广播地址，可使用 net.addresses()（ipnet 0.17+）
        Ok(net.hosts().collect())
    } else if range.contains('-') {
        // 起始-结束范围
        let parts: Vec<&str> = range.split('-').collect();
        if parts.len() != 2 {
            return Err("范围格式错误，应包含一个 '-'".into());
        }
        let start: IpAddr = parts[0].parse()?;
        let end: IpAddr = parts[1].parse()?;

        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let s = u32::from(s);
                let e = u32::from(e);
                if s > e {
                    return Err("起始 IP 大于结束 IP".into());
                }
                Ok((s..=e).map(|u| IpAddr::V4(Ipv4Addr::from(u))).collect())
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let s = u128::from(s);
                let e = u128::from(e);
                if s > e {
                    return Err("起始 IP 大于结束 IP".into());
                }
                Ok((s..=e).map(|u| IpAddr::V6(Ipv6Addr::from(u))).collect())
            }
            _ => Err("范围不能混合 IPv4 和 IPv6".into()),
        }
    } else {
        // 单个 IP
        Ok(vec![range.parse()?])
    }
}
