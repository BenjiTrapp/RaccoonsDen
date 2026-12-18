// Command cdpeval evaluates a JS file on a page and prints the result or the
// real exception text — which the CDP client's Execute() reduces to "Uncaught".
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: cdpeval <url> <jsfile>")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Println("read:", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	c := tunnel.NewCDPClient(9333)
	if err := c.Connect(ctx); err != nil {
		fmt.Println("connect:", err)
		os.Exit(1)
	}
	defer c.Close()
	if err := c.NavigateTo(ctx, os.Args[1]); err != nil {
		fmt.Println("nav:", err)
	}
	time.Sleep(9 * time.Second)
	out, err := c.Execute(ctx, string(b))
	fmt.Println("result:", out)
	if err != nil {
		fmt.Println("err:", err)
	}
}
