package descriptor_test

import (
	"fmt"

	"github.com/concertalis/security/descriptor"
)

func ExampleExport() {
	graph, err := descriptor.Export([]string{"users.write", "users.read", "users.write"})
	if err != nil {
		panic(err)
	}
	for _, node := range graph.Nodes {
		fmt.Printf("%s %s %s\n", node.ID, node.Kind, node.Name)
	}
	// Output:
	// permission:users.read permission users.read
	// permission:users.write permission users.write
}

func ExampleGraph_JSON() {
	graph, err := descriptor.Export(nil)
	if err != nil {
		panic(err)
	}
	data, err := graph.JSON()
	if err != nil {
		panic(err)
	}
	fmt.Print(string(data))
	// Output:
	// {
	//   "schema_version": 1,
	//   "revision": "103b92e45253890820db806383c5f4c25ae009d8cbada5f175afac93ddd445d1",
	//   "nodes": [],
	//   "edges": []
	// }
}
