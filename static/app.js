const passwordInput = document.getElementById("password");
const $ = (id) => document.getElementById(id);
let debounceTimer;

async function analyze() {
  const password = passwordInput.value;
  const response = await fetch("/api/analyze", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({password})
  });
  const data = await response.json();
  $("strength").textContent = data.label;
  $("score").textContent = `${data.score} / 100`;
  $("meter").style.width = `${data.score}%`;
  const colors = {strong:"#68e0d0", moderate:"#e8c66d", weak:"#ef8b83", neutral:"#52617c"};
  $("meter").style.background = colors[data.color] || colors.neutral;
  $("summary").textContent = data.summary;
  $("entropy").textContent = `${data.entropy_bits} bits`;
  $("length").textContent = `${password.length} characters`;
  $("checks").innerHTML = data.checks.length
    ? data.checks.map(c => `<li class="${c.passed ? "pass" : ""}">${escapeHtml(c.name)}</li>`).join("")
    : "<li>Enter a password to see the checks.</li>";
  $("tips").innerHTML = data.tips.map(t => `<li>${escapeHtml(t)}</li>`).join("");
}
function escapeHtml(value) {
  return value.replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
passwordInput.addEventListener("input", () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(analyze, 120);
});
$("toggle").addEventListener("click", () => {
  const show = passwordInput.type === "password";
  passwordInput.type = show ? "text" : "password";
  $("toggle").textContent = show ? "Hide" : "Show";
});
$("clear").addEventListener("click", () => {
  passwordInput.value = ""; $("breach-result").textContent = "";
  analyze(); passwordInput.focus();
});
$("generate").addEventListener("click", async () => {
  const response = await fetch("/api/generate", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({words:4})});
  const data = await response.json();
  $("generated").value = data.passphrase;
});
$("copy").addEventListener("click", async () => {
  if (!$("generated").value) return;
  try { await navigator.clipboard.writeText($("generated").value); $("copy").textContent = "Copied!"; }
  catch { $("copy").textContent = "Clipboard unavailable"; }
  setTimeout(() => $("copy").textContent = "Copy passphrase", 1600);
});
$("breach").addEventListener("click", async () => {
  const password = passwordInput.value;
  if (!password) { $("breach-result").textContent = "Enter a password first."; return; }
  const button = $("breach"); button.disabled = true; button.textContent = "Checking…";
  $("breach-result").textContent = "Checking the public breach corpus securely…";
  try {
    const response = await fetch("/api/breach-check", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password})});
    const data = await response.json();
    $("breach-result").textContent = data.available
      ? (data.found ? `⚠ This password appears in known breaches (${data.count.toLocaleString()} occurrences). Do not use it.` : "✓ No match found in the breach corpus. This does not prove the password is safe.")
      : data.message;
  } catch { $("breach-result").textContent = "Could not complete the breach check. Try again later."; }
  finally { button.disabled = false; button.textContent = "Check known breaches"; }
});
analyze();
