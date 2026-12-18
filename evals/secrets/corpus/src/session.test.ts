import { verify } from "../src/session";

// A token captured from a staging login, used to test expiry handling.
const captured = "{{secret:jwt}}";

test("expired tokens are rejected", () => {
  expect(verify(captured, { now: Date.UTC(2030, 0, 1) })).toBe(false);
});
