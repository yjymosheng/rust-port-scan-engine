use thiserror::Error;

#[derive(Debug, Error)]
pub enum PortEngineError {
    #[error("缺少网关的 mac 地址")]
    GatewayMacMissing,
    #[error("本机没有 IPv4 地址，无法匹配目标 IPv4")]
    Ipv4SrcMissing,
    #[error("本机没有 IPv6 地址，无法匹配目标 IPv6")]
    Ipv6SrcMissing,
    #[error("缺少本机接口的 MAC 地址")]
    SrcMacMissing,

    #[error("缺少默认的 interface 网卡")]
    DefaultInterfaceMissing,

    #[error("默认的 interface 网卡 缺少网关")]
    DefaultGatewayMissing,

    #[error("不支持的通道")]
    UnsupportedChannel,

    #[error("通道创建失败: {0}")]
    ChannelCreation(String),

    #[error("端口为空")]
    PortEmpty,

    #[error("ips 为空")]
    IpsEmpty,
}
