import { exec } from "child_process";
export function run(name: string) {
  child_process.exec("ping " + name);
  const result = eval("1 + " + name);
  return result;
}
