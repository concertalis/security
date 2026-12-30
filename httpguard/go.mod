module github.com/concertalis/security/httpguard

go 1.27

require (
	github.com/concertalis/http v0.5.0
	github.com/concertalis/security v0.2.0
)

require github.com/concertalis/validator v0.2.0 // indirect

replace github.com/concertalis/security => ../
