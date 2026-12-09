export function Footer() {
  return (
    <footer className="mt-10 flex flex-wrap items-center justify-between gap-2 border-t border-line px-6 py-4 text-xs text-muted">
      <span>
        <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" className="underline decoration-line underline-offset-2 hover:text-fg">
          IP geolocation by DB-IP
        </a>
      </span>
      <span className="tnum">ANTIBOT dashboard v{process.env.NEXT_PUBLIC_APP_VERSION}</span>
    </footer>
  );
}
