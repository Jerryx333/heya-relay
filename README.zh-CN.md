# Heya 中转

在外网也能连接你的 [Heya](https://github.com/Jerryx333/heya) 主机，无需在主机上开放入站端口。
Heya 客户端和主机各自通过 WebSocket 主动连接中转。隧道流量在客户端和主机之间端到端加密，
中转能转发流量，但看不到内容。

官方中转服务位于 [heya.hiyinni.com](https://heya.hiyinni.com/)。
如果你想用自己的服务器，请按[自建中转指南](docs/self-hosting.md)编译程序、配置 TLS，
并将客户端和主机都连到自建中转。

[English](README.md) · [中转协议](docs/protocol.md) ·
[安全](SECURITY.md) · [授权](LICENSING.md)
