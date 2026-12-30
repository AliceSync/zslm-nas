// Print only the paths of deterministic, public test vectors. No files,
// credentials, stdin or network addresses are accepted.
package main

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/otpqr"
)

func main() {
	for i := range 100 {
		seed := sha256.Sum256(fmt.Appendf(nil, "public-lab-%d", i))
		secret := base32.StdEncoding.EncodeToString(seed[:20])
		fmt.Println(otpqr.NAS("a"+strings.Repeat("x", i%31)+"@0123ABCD", secret))
		fmt.Println(otpqr.Server("test"+strings.Repeat("a", i%19)+".org", secret))
		if i%10 == 0 {
			for _, name := range []string{"仓库 3", strings.Repeat("家", 24)} {
				img, size := otpqr.Named(name, "alice@0123ABCD", secret)
				fmt.Println(size, img)
			}
		}
	}
}
