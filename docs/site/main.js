"use strict";

for (const button of document.querySelectorAll("[data-copy]")) {
  const label = button.textContent;
  button.addEventListener("click", async () => {
    const code = document.getElementById(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(code.textContent.trim());
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(code); // clipboard blocked: select it for the visitor
      button.textContent = "Selected";
    }
    setTimeout(() => { button.textContent = label; }, 1800);
  });
}

const payer = { a: "first", b: "last" };
const ruling = document.getElementById("ruling");
const choices = document.querySelectorAll("[data-side]");
for (const choice of choices) {
  choice.addEventListener("click", () => {
    const side = choice.dataset.side;
    for (const other of choices) other.setAttribute("aria-pressed", String(other === choice));
    const stamp = document.createElement("div");
    stamp.className = "stamp";
    stamp.textContent = "Hung jury";
    const text = document.createElement("p");
    text.textContent = `You ruled that the ${payer[side]} person pays. Buzzard refuses to rule, because the task never says. ` +
      "Both solutions are green, so without this step you would have merged one and never known there was a decision to make.";
    ruling.replaceChildren(stamp, text);
    ruling.classList.add("done");
  });
}
