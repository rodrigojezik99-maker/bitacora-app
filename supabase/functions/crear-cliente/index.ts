// Edge function "crear-cliente": el coach da de alta a un asesorado.
// Verifica que quien llama sea coach y crea la cuenta ya confirmada.
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Método no permitido" }, 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

  const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
  const { data: userData, error: userErr } = await admin.auth.getUser(token);
  if (userErr || !userData.user) return json({ error: "No autorizado" }, 401);

  const { data: me } = await admin.from("audit_profiles").select("role").eq("id", userData.user.id).maybeSingle();
  if (me?.role !== "coach") return json({ error: "Solo el coach puede dar de alta clientes" }, 403);

  let body: { email?: string; password?: string; full_name?: string; start_date?: string };
  try { body = await req.json(); } catch { return json({ error: "Datos inválidos" }, 400); }
  const email = (body.email || "").trim().toLowerCase();
  const password = body.password || "";
  const full_name = (body.full_name || "").trim().slice(0, 120);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Email inválido" }, 400);
  if (password.length < 6) return json({ error: "La contraseña necesita al menos 6 caracteres" }, 400);

  const { data, error } = await admin.auth.admin.createUser({
    email, password, email_confirm: true, user_metadata: { full_name },
  });
  if (error) {
    const msg = /already/i.test(error.message) ? "Ese email ya tiene una cuenta" : error.message;
    return json({ error: msg }, 400);
  }
  if (body.start_date && /^\d{4}-\d{2}-\d{2}$/.test(body.start_date)) {
    await admin.from("audit_profiles").update({ start_date: body.start_date }).eq("id", data.user.id);
  }
  return json({ id: data.user.id, email });
});
