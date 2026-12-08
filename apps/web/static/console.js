(() => {
  async function postJSON(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // Live orchestrator status polling every 3s on pages that embed #orchestrator-live
  const orchPanel = document.getElementById("orchestrator-live");
  const orchBody = document.getElementById("orchestrator-partial-body");
  if (orchPanel && orchBody && orchPanel.dataset.pollUrl) {
    setInterval(async () => {
      try {
        const res = await fetch(orchPanel.dataset.pollUrl, { headers: { Accept: "text/html" } });
        if (res.ok) orchBody.innerHTML = await res.text();
      } catch (_) {}
    }, 3000);
  }

  // Applications actions: Deploy & Sync Nginx Domains
  const appFeedback = document.getElementById("app-action-feedback");
  document.querySelectorAll(".js-deploy-app").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const data = await postJSON(btn.dataset.endpoint, { environment: btn.dataset.env || "production" });
        if (appFeedback) appFeedback.textContent = `Queued deployment ${data.deployment?.id || ""} (op ${data.operation?.id || ""}).`;
      } catch (err) {
        if (appFeedback) appFeedback.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
  });

  document.querySelectorAll(".js-configure-app-domains").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const data = await postJSON(btn.dataset.endpoint, { enable_https: true });
        if (appFeedback) appFeedback.textContent = `Queued Nginx configuration for ${(data.domains || []).join(", ")}.`;
      } catch (err) {
        if (appFeedback) appFeedback.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
  });

  // Create application form
  const createAppForm = document.getElementById("create-app-form");
  if (createAppForm) {
    createAppForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const status = document.getElementById("create-app-status");
      const fd = new FormData(createAppForm);
      const orgId = createAppForm.dataset.orgId;
      const projectId = fd.get("project_id");
      const rawDomains = String(fd.get("domains") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      try {
        await postJSON(`/api/v1/orgs/${orgId}/projects/${projectId}/applications`, {
          server_id: fd.get("server_id"),
          slug: fd.get("slug"),
          name: fd.get("name"),
          repository_url: fd.get("repository_url"),
          branch: fd.get("branch"),
          build_mode: "managed",
          image_ref: fd.get("image_ref"),
          container_port: Number(fd.get("container_port")),
          health_check_path: fd.get("health_check_path"),
          domains: rawDomains,
        });
        window.location.reload();
      } catch (err) {
        if (status) status.textContent = err.message;
      }
    });
  }

  // Register server form
  const regSrvForm = document.getElementById("register-server-form");
  if (regSrvForm) {
    regSrvForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const status = document.getElementById("register-server-status");
      const fd = new FormData(regSrvForm);
      const orgId = regSrvForm.dataset.orgId;
      try {
        await postJSON(`/api/v1/orgs/${orgId}/servers`, {
          name: fd.get("name"),
          host: fd.get("host"),
          ssh_port: Number(fd.get("ssh_port")),
          ssh_user: fd.get("ssh_user"),
          host_key_fingerprint: fd.get("host_key_fingerprint"),
        });
        window.location.reload();
      } catch (err) {
        if (status) status.textContent = err.message;
      }
    });
  }

  // Deployments rollback
  const depFeedback = document.getElementById("deploy-action-feedback");
  document.querySelectorAll(".js-rollback-dep").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const data = await postJSON(btn.dataset.endpoint, { environment: "production" });
        if (depFeedback) depFeedback.textContent = `Queued rollback deployment ${data.deployment?.id || ""}.`;
      } catch (err) {
        if (depFeedback) depFeedback.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
  });

  // Operations logs & cancel
  const opFeedback = document.getElementById("op-action-feedback");
  const logsPanel = document.getElementById("op-logs-panel");
  const logsOutput = document.getElementById("op-logs-output");
  document.querySelectorAll(".js-view-op-logs").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await fetch(btn.dataset.endpoint);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "failed to fetch logs");
        const lines = (data.logs || []).map((l) => `[${l.sequence}] [${l.stream}] ${l.line}`);
        if (logsOutput) logsOutput.textContent = lines.length ? lines.join("\n") : "(no log lines emitted yet)";
        if (logsPanel) logsPanel.style.display = "block";
      } catch (err) {
        if (opFeedback) opFeedback.textContent = err.message;
      }
    });
  });

  document.querySelectorAll(".js-cancel-op").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await postJSON(btn.dataset.endpoint, {});
        window.location.reload();
      } catch (err) {
        if (opFeedback) opFeedback.textContent = err.message;
        btn.disabled = false;
      }
    });
  });

  // Server detail: Port 80/443 reachability check
  const reachBtn = document.getElementById("port-reachability-btn");
  const reachOut = document.getElementById("port-reachability-result");
  if (reachBtn && reachOut) {
    reachBtn.addEventListener("click", async () => {
      reachBtn.disabled = true;
      reachOut.textContent = "Checking TCP ports 80 and 443...";
      const domainInput = document.querySelector('#domain-dns-preflight input[name="domain"]');
      const domain = domainInput ? domainInput.value.trim() : "";
      try {
        const data = await postJSON(reachBtn.dataset.endpoint, { domain, ports: [80, 443] });
        const summary = (data.ports || [])
          .map((p) => `Port ${p.port}: ${p.reachable ? "reachable" : `unreachable (${p.error || "blocked"})`}`)
          .join(" · ");
        reachOut.textContent = `${data.host} — ${summary}`;
      } catch (err) {
        reachOut.textContent = err.message;
      } finally {
        reachBtn.disabled = false;
      }
    });
  }

  // Server detail: Nginx site config
  const nginxForm = document.getElementById("nginx-site-form");
  const nginxFeedback = document.getElementById("nginx-site-feedback");
  if (nginxForm && nginxFeedback) {
    nginxForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(nginxForm);
      try {
        const data = await postJSON(nginxForm.dataset.endpoint, {
          domain: fd.get("domain"),
          upstream_port: Number(fd.get("upstream_port")),
          enable_https: fd.get("enable_https") === "on",
          client_max_body_mb: 20,
        });
        nginxFeedback.textContent = `Queued nginx.configure_site (${data.operation_id || ""}).`;
      } catch (err) {
        nginxFeedback.textContent = err.message;
      }
    });
  }

  // Server detail: Certificate issue & renewal dry-run
  const certForm = document.getElementById("cert-issue-form");
  const certFeedback = document.getElementById("cert-feedback");
  if (certForm && certFeedback) {
    certForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(certForm);
      try {
        const data = await postJSON(certForm.dataset.endpoint, {
          domain: fd.get("domain"),
          email: fd.get("email"),
          staging: fd.get("staging") === "on",
        });
        certFeedback.textContent = `Queued certificate.issue (${data.operation_id || ""}).`;
      } catch (err) {
        certFeedback.textContent = err.message;
      }
    });
  }

  document.querySelectorAll(".js-renew-test").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const data = await postJSON(btn.dataset.endpoint, { domain: btn.dataset.domain, dry_run: true });
        if (certFeedback) certFeedback.textContent = `Queued certificate.renew_test (${data.operation_id || ""}).`;
      } catch (err) {
        if (certFeedback) certFeedback.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
  });
})();
