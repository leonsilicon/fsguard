import { describe, expect, test } from "bun:test";
import { runSteps, type Step } from "../src/setup.ts";

/** A step that finishes after `polls` more checks once started, or never. */
function fakeStep(title: string, polls: number | "done", events: string[], timeout?: number): Step {
  let left = polls === "done" ? 0 : Infinity;
  return {
    title,
    timeout,
    done: () => left-- <= 0,
    start: () => {
      events.push(`start ${title}`);
      left = polls as number;
    },
  };
}
function fakeIo(interactive = true) {
  const io = { logs: [] as string[], sleeps: 0, interactive, log: (t: string) => void io.logs.push(t), sleep: async () => void io.sleeps++ };
  return io;
}

describe("runSteps", () => {
  test("skips finished steps and waits for the rest, in order", async () => {
    const events: string[] = [];
    const io = fakeIo();
    const steps = [fakeStep("a", "done", events), fakeStep("b", 0, events), fakeStep("c", 3, events)];
    expect(await runSteps(steps, io)).toBe(2);
    expect(events).toEqual(["start b", "start c"]);
    expect(io.sleeps).toBe(3);
    expect(io.logs[0]).toBe("[1/3] a: done");
  });

  test("does nothing when everything is done", async () => {
    expect(await runSteps([fakeStep("a", "done", [])], fakeIo(false))).toBe(0);
  });

  test("stops before a step that needs the user when there's no terminal", async () => {
    const events: string[] = [];
    await expect(runSteps([fakeStep("a", 0, events)], fakeIo(false))).rejects.toThrow("Run this in a terminal");
    expect(events).toEqual([]);
  });

  test("gives up after the timeout, without starting later steps", async () => {
    const events: string[] = [];
    const io = fakeIo();
    await expect(runSteps([fakeStep("a", Infinity, events, 10), fakeStep("b", 0, events)], io)).rejects.toThrow("didn't finish");
    expect(events).toEqual(["start a"]);
    expect(io.sleeps).toBe(5);
  });
});
