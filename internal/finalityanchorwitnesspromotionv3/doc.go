// Package finalityanchorwitnesspromotionv3 defines canonical, signed evidence
// that a Witness accepted a monotonic HA generation advance. It is an isolated
// comparator protocol: production authority still requires a protected Witness
// signing key, old-primary/application/HSM fencing, and a transactional restore
// controller which persists and consumes the evidence exactly once.
package finalityanchorwitnesspromotionv3
