import { execFile } from "child_process";

export function run(): void {
  execFile("git", ["status"]);
}
