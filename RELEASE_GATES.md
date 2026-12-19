# v1.0 release gates

Do not claim stable v1.0 until evidence exists for each item.

- [x] Unit/regression suite and isolated Nginx/Apache fixture tests.
- [x] Synthetic detector benchmark, localhost-only Nginx/backend comparison.
- [x] Explicit route/source scope, manual approval, observation, no SSH/firewall modification.
- [ ] Real ISPmanager, FastPanel, HestiaCP, VestaCP, aaPanel installations with supported Nginx versions and Apache-only deployments; test real apply, panel regeneration, rollback, reload failures and unrelated site behavior.
- [ ] Realistic labeled benign and malicious HTTP replays, including flash crowds, multi-route rotation, bot impersonation and proxy traffic; report precision/recall, false positive rate and latency by workload.
- [ ] Comparative load tests against representative alternatives under identical workloads and policy scope; report backend CPU, memory, latency and requests admitted.
- [x] Partial file-write failure, deferred termination signal, failed rollback reload and repeated rollback regression tests.
- [ ] Full fault-injection matrix: disk full, SIGKILL at each transaction boundary, power loss, concurrent panel changes and existing WAF/limits.
- [ ] Independent security review and real client staging signoff.

Known limitations: no resident adaptive loop, no verified good-bot reputation feed, no universal application-aware WAF, no protection against saturated network links; Apache request-frequency mitigation is not equivalent to Nginx. Rate limits may reject legitimate visitors on the same route. No active SSH changes. Unknown deployments refuse application.
