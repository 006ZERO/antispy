# Host the Anti-Spy demo on Cloudflare

This deploys the Go gateway, Chat, Dashboard, File Analysis and Policy Sandbox to a Cloudflare Container. The two model endpoints are simulated. Use fictional prompts and files. The receiver and audit counters live in memory and reset when the container stops.

You need a Cloudflare account on the Workers Paid plan, Node.js, and a running Docker engine. Run the following from the project root.

```bash
npx wrangler@4.162.0 login
npx wrangler@4.162.0 deploy
npx wrangler@4.162.0 secret put DEMO_PASSWORD
npx wrangler@4.162.0 secret put ORIGIN_SECRET
```

Generate two different values with `openssl rand -hex 24` and enter one at each secret prompt. Share only the demo password with your tester. Keep the origin secret private and stable. The Worker returns 503 until both secrets are set.

Open `/chat` on the HTTPS URL printed by Wrangler. Sign in as `tester` with the demo password. Open `/receiver/` on the same hostname to compare what the simulated cloud received. To verify the deployment, try **Tools → Arabic phone and ID**, then **Payroll** and **API key fixture**. Only the first request should reach the receiver.

The Worker checks the tester password before starting a container. The only receiver routes forwarded by the Worker are its page, the capture endpoint, and the reset endpoint. All testers with the same password share the same demo activity and receiver. Close dashboard tabs after testing so their refresh requests do not keep the container active.

[Cloudflare Containers setup](https://developers.cloudflare.com/containers/get-started/) · [Cloudflare Containers pricing](https://developers.cloudflare.com/containers/platform/pricing/)
