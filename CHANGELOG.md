# Changelog

## [1.2.4](https://github.com/sSeewald/vwitch/compare/v1.2.3...v1.2.4) (2026-12-17)


### Bug Fixes

* bump Go to 1.27.5 and golang.org/x/net to 0.65.0 ([#26](https://github.com/sSeewald/vwitch/issues/26)) ([5ba3721](https://github.com/sSeewald/vwitch/commit/5ba372196bb67c7de0feb488174d713aa8718f95))

## [1.2.3](https://github.com/sSeewald/vwitch/compare/v1.2.2...v1.2.3) (2026-11-06)


### Bug Fixes

* camouflage shield before the client name ([#15](https://github.com/sSeewald/vwitch/issues/15)) ([c36ab8f](https://github.com/sSeewald/vwitch/commit/c36ab8ff1418a36086f00fabfb2cf6e607ef5c57))
* self-signed admin certificate accepted by Apple devices ([#14](https://github.com/sSeewald/vwitch/issues/14)) ([7c5dfb3](https://github.com/sSeewald/vwitch/commit/7c5dfb3e9cd9ccbf6ed95434596817ddf13b1722))

## [1.2.2](https://github.com/sSeewald/vwitch/compare/v1.2.1...v1.2.2) (2026-11-06)


### Bug Fixes

* show each client's camouflage level ([#12](https://github.com/sSeewald/vwitch/issues/12)) ([6c57ff8](https://github.com/sSeewald/vwitch/commit/6c57ff890e31bacdd32f9413070ec0b098fd653a))

## [1.2.1](https://github.com/sSeewald/vwitch/compare/v1.2.0...v1.2.1) (2026-11-06)


### Features

* admin UI access as a switch per ingress ([7f54eb4](https://github.com/sSeewald/vwitch/commit/7f54eb4a45b09b042ec30de922c6c20cae4d2469))
* show blocked lookups and connections as red bars in the traffic charts, overall and per client ([7f54eb4](https://github.com/sSeewald/vwitch/commit/7f54eb4a45b09b042ec30de922c6c20cae4d2469))


### Bug Fixes

* name and reset connections blocked by the country filter ([#9](https://github.com/sSeewald/vwitch/issues/9)) ([7f54eb4](https://github.com/sSeewald/vwitch/commit/7f54eb4a45b09b042ec30de922c6c20cae4d2469))

## [1.2.0](https://github.com/sSeewald/vwitch/compare/v1.1.1...v1.2.0) (2026-11-06)


### Features

* block domains for all clients and block or allow countries by their registered address ranges, with a block log ([78e6eab](https://github.com/sSeewald/vwitch/commit/78e6eabe4cd33ff4ee54838b15b7e7cec471961e))
* ingresses, blocking, activity and AmneziaWG 3.1 ([#7](https://github.com/sSeewald/vwitch/issues/7)) ([78e6eab](https://github.com/sSeewald/vwitch/commit/78e6eabe4cd33ff4ee54838b15b7e7cec471961e))

## [1.1.1](https://github.com/sSeewald/vwitch/compare/v1.1.0...v1.1.1) (2026-11-06)


### Bug Fixes

* endpoint, upgrade restart, security check and card layout ([#4](https://github.com/sSeewald/vwitch/issues/4)) ([5b201e0](https://github.com/sSeewald/vwitch/commit/5b201e0f6df056a2c4a63f24ade4e701c0701b1c))

## [1.1.0](https://github.com/sSeewald/vwitch/compare/v1.0.0...v1.1.0) (2026-11-06)


### Features

* domain routes and admin UI for VPN clients ([#2](https://github.com/sSeewald/vwitch/issues/2)) ([b84b63d](https://github.com/sSeewald/vwitch/commit/b84b63d27cd98d1322beb591bfaa6d74235e3958))

## 1.0.0 (2026-11-06)


### Features

* initial vwitch implementation ([b498454](https://github.com/sSeewald/vwitch/commit/b49845413c0d761ce570eaacdbfc741e2f7d97ee))
