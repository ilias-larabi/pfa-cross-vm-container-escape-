package main

import (
"fmt"
"log"
"net/http"
"os"
)

func main() {
http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
fmt.Fprintf(w, "ok uid=%d\n", os.Getuid())
})
log.Println("pfa-app ecoute sur :8080")
log.Fatal(http.ListenAndServe(":8080", nil))
}
