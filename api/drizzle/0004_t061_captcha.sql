ALTER TABLE "orgs" ADD COLUMN IF NOT EXISTS "captcha_provider" text DEFAULT 'none' NOT NULL;--> statement-breakpoint
ALTER TABLE "orgs" ADD COLUMN IF NOT EXISTS "captcha_site_key" text;--> statement-breakpoint
ALTER TABLE "orgs" ADD COLUMN IF NOT EXISTS "captcha_secret_enc" text;--> statement-breakpoint
ALTER TABLE "orgs" ADD COLUMN IF NOT EXISTS "captcha_min_score" double precision DEFAULT 0.5 NOT NULL;--> statement-breakpoint
ALTER TABLE "orgs" ADD COLUMN IF NOT EXISTS "captcha_use_for_interactive" boolean DEFAULT true NOT NULL;
