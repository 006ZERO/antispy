# Run the Anti-Spy demo on Render Free

Render hosts the Go gateway and both simulated models, so your computer can be off. Anyone with the link can open the demo. Use fictional data for prompts and CSV files. The Dashboard and receiver use a browser cookie to show activity from that browser. The service keeps recent session data in memory and clears it when it restarts.

1. In Render, connect the private GitHub repository and give Render access to `006ZERO/antispy`. Keep the repository private.
2. Choose **New → Blueprint**. Select the branch with `render.yaml` and confirm that the web service uses the **Free** plan.
3. After deployment, open the service's HTTPS URL with `/chat` appended. Open `/receiver/` in the same browser to inspect the simulated cloud capture. Render generates two gateway tokens for use inside the container.

Send **Arabic phone and ID**, **Payroll**, and **API key fixture** from Chat's Tools menu. The receiver should count only the redacted first request. Check the Dashboard for all three decisions.

Render Free sleeps after 15 minutes without traffic. The first visit after sleep can take about a minute. Close the Dashboard after testing because it polls for activity.

If you already own a domain managed by Cloudflare, you can optionally point a subdomain to the Render service using its custom domain settings. The default Render HTTPS link works on its own.

[Render Free limits](https://render.com/docs/free) · [Configure Cloudflare DNS for Render](https://render.com/docs/configure-cloudflare-dns)
