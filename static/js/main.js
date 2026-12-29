// Dynamic key-value row helpers for Metrics and Hyperparameters in project_new.html
function addKvRow(containerId, keyName, valName, keyPlaceholder, valPlaceholder) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const row = document.createElement("div");
  row.className = "kv-row";
  row.innerHTML = `
    <input type="text" name="${keyName}" placeholder="${keyPlaceholder}">
    <input type="text" name="${valName}" placeholder="${valPlaceholder}">
    <button type="button" class="btn btn-sm btn-danger" onclick="this.parentElement.remove()">Remove</button>
  `;
  container.appendChild(row);
}
