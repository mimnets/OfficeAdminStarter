// Copy buttons, and the confirmation box in front of dangerous commands.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("button.copy");
  if (!button) return;
  const code = button.parentElement.querySelector("code");
  let ok = true;
  try {
    await navigator.clipboard.writeText(code.textContent);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(code);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    ok = document.execCommand("copy");
  }
  button.textContent = ok ? "কপি হয়েছে" : "হাতে কপি করুন";
  setTimeout(() => { button.textContent = "কপি"; }, 2500);
});

document.addEventListener("change", (event) => {
  if (!event.target.matches(".allow-copy")) return;
  event.target.closest(".command").querySelector("button.copy").disabled = !event.target.checked;
});

// Browsers can restore a ticked box after going back while the button is still disabled.
for (const box of document.querySelectorAll(".allow-copy")) box.checked = false;
