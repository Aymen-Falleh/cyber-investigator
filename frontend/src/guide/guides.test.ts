import { describe, expect, it } from "vitest";
import { fill, GUIDES, WHENS } from "./guides";

const all = GUIDES.flatMap((guide) => WHENS.flatMap(({ id }) => guide.steps(id).map((step) => ({ guide, step }))));

describe("the log guides", () => {
  it("only read or copy, and never touch a running system", () => {
    const allowed = /^(sudo )?(docker (ps|logs|compose logs|top|diff|commit)|npx vercel logs|tar czf|journalctl|ps aux|last|mkdir|wevtutil epl|kubectl logs)\b/;
    for (const { step } of all) if (step.command) expect(step.command).toMatch(allowed);
  });
  it("each lead to at least one log and link to an official page", () => {
    for (const guide of GUIDES) {
      const steps = guide.steps("unsure");
      expect(steps.some((s) => s.log), guide.id).toBe(true);
      if (guide.id !== "other") expect(steps.some((s) => s.source?.url.startsWith("https://")), guide.id).toBe(true);
    }
  });
  it("cover a little more time than the visitor thinks", () => {
    const docker = GUIDES[0];
    expect(docker.steps("hour")[1].command).toContain("--since 3h");
    expect(docker.steps("unsure")[1].command).not.toContain("--since");
  });
  it("cannot be used to build a dangerous command", () => {
    expect(fill("docker logs {name}", GUIDES[0], "web; rm -rf / $(id)")).toBe("docker logs webrm-rfid");
    expect(fill("docker logs {name}", GUIDES[0], " ")).toBe("docker logs web");
  });
});
