export function run(task: () => void): void {
  try { task(); } catch (err) {}
}
