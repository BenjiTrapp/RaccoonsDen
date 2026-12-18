//go:build !nocap_cloud

package command

// Cloud post-exploitation (AWS/Azure/K8s, Go-native, no vendor SDK).

func registerCapCloud(e *Executor) {
	e.Register(NewCloudCommand())
}
