export function render(target: HTMLElement, value: string): void {
  target.textContent = value;
  target.innerHTML = '<p class="empty">Waiting for data.</p>';
  target.outerHTML = '';
  target.innerHTML = value.length ? '<span>ready</span>' : '<span>empty</span>';
  target.innerHTML = `<p>static template</p>`;
}
