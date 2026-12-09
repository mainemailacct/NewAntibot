import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "postgresql",
  schema: "./src/db/schema.ts",
  out: "./drizzle",
  dbCredentials: {
    url: process.env.AB_DATABASE_URL ?? "postgres://antibot:antibot@localhost:5432/antibot",
  },
});
