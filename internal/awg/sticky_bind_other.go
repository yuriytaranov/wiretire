//go:build !linux

package awg

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

func defaultAWGDeviceBind(_ uint16) conn.Bind {
	return conn.NewDefaultBind()
}
