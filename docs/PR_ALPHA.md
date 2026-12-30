# Draft PR for the Nemo QA gateway

Base 9a6f850 on dev/auth-tracing. Review the preceding work since main
931c3db separately. Keep this branch private pending owner approval.

* Exercise HTTP/2 ALPN and authority validation, tight login budgets and
  exact loopback proxy opt-in. Review stream cancellation under load.
* Use Kelp 5efd553 control v1, verify account-wide logout with disposable
  accounts and inspect only aggregate saved-login classifications.
* Check concurrent origin misses, redirect refusal, cache validation and
  upstream timeouts. Compare equivalent workloads before performance claims.

Run the Rust workflow locally plus the disposable Kelp integration in README.
For rollback restore the previous binary and config together. Keep Kelp
compatible with the selected wire version. See docs/RECOVERY.md.
Public deployment and a version bump remain out of scope for this draft.
