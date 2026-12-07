document.addEventListener("DOMContentLoaded", () => {
  const userSelect = document.getElementById("user_id");
  const mfaBox = document.getElementById("mfa-box");
  if (userSelect && mfaBox) {
    const toggleMfa = () => {
      const opt = userSelect.options[userSelect.selectedIndex];
      const hasMfa = opt && opt.dataset.mfa === "1";
      mfaBox.style.display = hasMfa ? "block" : "none";
    };
    userSelect.addEventListener("change", toggleMfa);
    toggleMfa();
  }
});
