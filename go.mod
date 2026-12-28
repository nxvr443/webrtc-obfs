module github.com/nxvr443/webrtc-obfs

go 1.26.0

require (
	github.com/pion/dtls/v3 v3.1.4
	github.com/pion/stun/v3 v3.1.6
	golang.org/x/crypto v0.48.0
)

require (
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v4 v4.0.2 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	golang.org/x/sys v0.41.0 // indirect
)

replace github.com/pion/dtls/v3 => ./third_party/pion-dtls
