// Returns the public (publishable) Supabase settings the browser needs.
// Values come from the Netlify environment variables; secret keys are never returned.

function isSecretKey(key: string): boolean {
  if (key.startsWith("sb_secret_")) return true;
  // Legacy JWT keys: refuse anything that is not the public "anon" role.
  const parts = key.split(".");
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
      return payload?.role !== "anon";
    } catch {
      return true;
    }
  }
  return false;
}

export default async () => {
  const url = (Netlify.env.get("VITE_SUPABASE_URL") || "").trim().replace(/\/+$/, "");
  const key = (Netlify.env.get("VITE_SUPABASE_ANON_KEY") || "").trim();

  const headers = { "Cache-Control": "no-store" };

  if (!/^https:\/\/[a-z0-9.-]+$/i.test(url) || !key || isSecretKey(key)) {
    return Response.json(
      { error: "Supabase is not configured correctly for this site." },
      { status: 503, headers },
    );
  }

  return Response.json({ supabaseUrl: url, supabaseKey: key }, { headers });
};

export const config = { path: "/api/config" };
