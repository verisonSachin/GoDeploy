(() => {
  const form = document.getElementById("domain-dns-preflight");
  const output = document.getElementById("domain-dns-result");
  if (!form || !output) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    const domain = new FormData(form).get("domain");
    output.textContent = "Checking DNS records...";
    button.disabled = true;

    try {
      const response = await fetch(form.dataset.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "DNS preflight failed");

      const heading = document.createElement("p");
      heading.textContent = result.verified
        ? `${result.domain} resolves to this server.`
        : `${result.domain} is not yet verified${result.error ? `: ${result.error}` : "."}`;
      const records = document.createElement("ul");
      for (const record of result.required_records || []) {
        const item = document.createElement("li");
        item.textContent = `${record.type} ${record.name} -> ${record.value}`;
        records.append(item);
      }
      if (result.resolved_addresses?.length) {
        const resolved = document.createElement("p");
        resolved.textContent = `Currently resolves to: ${result.resolved_addresses.join(", ")}`;
        output.replaceChildren(heading, records, resolved);
      } else {
        output.replaceChildren(heading, records);
      }
    } catch (error) {
      output.textContent = error.message || "DNS preflight failed";
    } finally {
      button.disabled = false;
    }
  });
})();
