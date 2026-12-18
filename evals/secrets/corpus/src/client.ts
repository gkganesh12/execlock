export const config = {
  apiBase: "https://api.acme.example/v2",
  token: process.env.ACME_TOKEN ?? "",
  password: process.env.ACME_PASSWORD,
  // Content hash of the bundled schema, checked at start-up.
  schemaSha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  commit: "3f8a1c2e9b7d6f5a4c3b2a1908f7e6d5c4b3a291",
  requestId: "6f1c2a9e-4b7d-4e3a-9c8b-2d1e0f9a8b7c",
};
