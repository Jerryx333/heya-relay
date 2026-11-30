# Heya Relay

Reach your [Heya](https://github.com/Jerryx333/heya) host from another network
without opening an inbound port on the host. Both Heya and the host connect
outbound to the relay over WebSocket. They encrypt tunnel traffic end to end,
so the relay can route the connection but cannot read its contents.

The official Heya relay service is at [heya.hiyinni.com](https://heya.hiyinni.com/).
To run a relay on your own infrastructure, follow the
[self-hosting guide](docs/self-hosting.md) to build the server, set up TLS and
connect both endpoints.

[中文](README.zh-CN.md) · [Protocol](docs/protocol.md) ·
[Security](SECURITY.md) · [Licensing](LICENSING.md)
