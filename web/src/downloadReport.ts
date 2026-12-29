// SPDX-License-Identifier: GPL-3.0-or-later
import type { ReportDocument } from "./api";

export function downloadReport(result: ReportDocument<unknown>, kind: "comparison" | "fixture-profiles" | "platform-observations" | "world-study") {
  const url = URL.createObjectURL(result.file);
  const link = document.createElement("a");
  link.href = url;
  link.download = `chameleon-${kind}.${result.sha256}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
