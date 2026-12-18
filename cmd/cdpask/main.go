// Command cdpask asks the console's page one question over CDP.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	c := tunnel.NewCDPClient(9333)
	if err := c.Connect(ctx); err != nil {
		fmt.Println("connect:", err)
		os.Exit(1)
	}
	defer c.Close()
	if err := c.NavigateTo(ctx, "http://fld-a-op:8729/"); err == nil {
		time.Sleep(5 * time.Second)
	}
	for _, js := range os.Args[1:] {
		out, err := c.Execute(ctx, js)
		if err != nil {
			fmt.Println("err:", err)
			continue
		}
		fmt.Println(out)
		time.Sleep(600 * time.Millisecond)
	}
}
