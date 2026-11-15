const ui = {
  get: id => document.getElementById(id),
  element(tag, text, css) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (css) element.className = css;
    return element;
  },
  async json(url, body) {
    const options = {cache: 'no-store'};
    if (body !== undefined) {
      options.method = 'POST';
      options.headers = {'Content-Type': 'application/json'};
      options.body = JSON.stringify(body);
    }
    const response = await fetch(url, options);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error?.message || 'Request failed.');
    return data;
  },
  label(action) {
    return {ALLOW: 'Allow', REDACT: 'Redact', ROUTE_LOCAL: 'Keep local', BLOCK: 'Block'}[action] || action;
  },
  badge(action) {
    return ui.element('span', ui.label(action), 'badge ' + action);
  },
  entities(counts) {
    return Object.entries(counts || {}).sort(([a], [b]) => a.localeCompare(b))
      .map(([type, count]) => type + ' ×' + count).join(' · ') || 'None';
  },
  cell(row, value, css) {
    row.append(ui.element('td', value, css));
    return row.lastElementChild;
  }
};
