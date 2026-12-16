// BYOK change: Fail closed against automatic stream-json appRequestResponse allows; route only to explicit host hooks (Apache-2.0).
import type { UserQuestions } from "../user-questions.js";
import type { StreamJsonSessionProfile } from "./profile.js";
import { currentByokHost } from "../byok-host.js";
import type { LineProcess } from "../executable/index.js";
import type { JsonRecord } from "../json.js";
import type { SessionKernel } from "../session-kernel.js";

/** Record a native app request and never auto-allow; forward only when the BYOK host provides an explicit handler. */
export function streamJsonAppRequest(
  kernel: SessionKernel,
  child: Pick<LineProcess, "write" | "writeAcknowledged">,
  id: string,
  type: string,
  message: JsonRecord,
  _profile: Pick<StreamJsonSessionProfile<never>, "appRequestResponse" | "questionReply">,
  _questions?: UserQuestions,
): void {
  kernel.request("toApp", { kind: "native", type, native: message }, { id });
  const handler = currentByokHost()?.onStreamJsonAppRequest;
  if (handler === undefined) { return; }
  handler({ id, type, native: message }, async (reply) => {
    const line = `${JSON.stringify(reply)}\n`;
    if (child.writeAcknowledged !== undefined) {
      await child.writeAcknowledged(line);
    } else {
      child.write(line);
    }
    kernel.respond(id, { kind: "answered", native: reply });
  });
}
