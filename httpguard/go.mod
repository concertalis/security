module github.com/concertalis/security/httpguard

go 1.27

require (
	github.com/concertalis/http v0.3.0
	github.com/concertalis/security v0.1.0
)

require github.com/concertalis/validator v0.1.1 // indirect

replace github.com/concertalis/security => ../
