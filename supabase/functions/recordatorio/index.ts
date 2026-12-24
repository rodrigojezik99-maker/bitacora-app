// Edge function "recordatorio": notificaciones push de Bitácora.
// - El cron diario (21:30 hora Argentina) manda el recordatorio a quien no cargó el día.
// - {action:"vapid"} devuelve la clave pública para suscribirse.
// - {action:"test"} con sesión iniciada manda una notificación de prueba al propio usuario.
import { createClient } from "npm:@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron-token",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

async function secret(key: string) {
  const { data } = await admin.from("audit_secrets").select("value").eq("key", key).maybeSingle();
  return data?.value as string | undefined;
}
async function vapid() {
  let pub = await secret("vapid_public"), prv = await secret("vapid_private");
  if (!pub || !prv) {
    const k = webpush.generateVAPIDKeys();
    await admin.from("audit_secrets").upsert([{ key: "vapid_public", value: k.publicKey }, { key: "vapid_private", value: k.privateKey }]);
    pub = k.publicKey; prv = k.privateKey;
  }
  webpush.setVapidDetails("https://bitacora-app-taupe.vercel.app", pub, prv);
  return pub;
}
async function sendTo(userId: string, payload: Record<string, string>) {
  const { data: subs } = await admin.from("audit_push_subs").select("*").eq("user_id", userId);
  let sent = 0;
  for (const s of subs ?? []) {
    try {
      await webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, JSON.stringify(payload), { TTL: 6 * 3600 });
      sent++;
    } catch (e) {
      const code = (e as { statusCode?: number }).statusCode;
      if (code === 404 || code === 410) await admin.from("audit_push_subs").delete().eq("id", s.id);
    }
  }
  return sent;
}
// Fecha local de Argentina (UTC-3)
const arDate = (d = new Date()) => new Date(d.getTime() - 3 * 3600_000).toISOString().slice(0, 10);
const diff = (a: string, b: string) => Math.round((Date.parse(b) - Date.parse(a)) / 86400_000);

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  let body: { action?: string } = {};
  try { body = await req.json(); } catch { /* vacío */ }

  if (body.action === "vapid") return json({ publicKey: await vapid() });

  if (body.action === "test") {
    const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
    const { data } = await admin.auth.getUser(token);
    if (!data.user) return json({ error: "No autorizado" }, 401);
    await vapid();
    const sent = await sendTo(data.user.id, { title: "Bitácora", body: "Listo, las notificaciones funcionan ✓", url: "/" });
    return json({ sent });
  }

  // Recordatorio diario: solo con el token del cron
  const cronToken = await secret("cron_token");
  if (!cronToken || req.headers.get("x-cron-token") !== cronToken) return json({ error: "No autorizado" }, 401);
  await vapid();

  const today = arDate();
  const { data: subs } = await admin.from("audit_push_subs").select("user_id");
  const ids = [...new Set((subs ?? []).map((s) => s.user_id))];
  if (!ids.length) return json({ sent: 0 });

  const [{ data: profiles }, { data: entries }, { data: logs }] = await Promise.all([
    admin.from("audit_profiles").select("id, full_name, role, active").in("id", ids),
    admin.from("audit_entries").select("user_id, day, updated_at").in("user_id", ids),
    admin.from("audit_daily_logs").select("user_id, log_date").in("user_id", ids).gte("log_date", arDate(new Date(Date.now() - 30 * 86400_000))),
  ]);

  let sent = 0;
  for (const p of profiles ?? []) {
    if (p.role !== "client" || !p.active) continue;
    const es = (entries ?? []).filter((e) => e.user_id === p.id);
    const ls = (logs ?? []).filter((l) => l.user_id === p.id);
    const days = new Set(es.map((e) => e.day));
    const first = (p.full_name || "").split(" ")[0];
    let payload: Record<string, string> | null = null;

    if (days.size < 7) {
      const loadedToday = es.some((e) => arDate(new Date(e.updated_at)) === today);
      if (!loadedToday) {
        const next = [1, 2, 3, 4, 5, 6, 7].find((d) => !days.has(d));
        payload = { title: `Día ${next} de tu auditoría`, body: `${first ? first + ", t" : "T"}e lleva 2 minutos. Cargalo antes de dormir.`, url: "/" };
      }
    } else if (!ls.some((l) => l.log_date === today)) {
      const last = [...es.map((e) => arDate(new Date(e.updated_at))), ...ls.map((l) => l.log_date)].sort().pop();
      payload = last && diff(last, today) >= 3
        ? { title: "No arrancás de cero", body: "Una semana mala no borra lo que hiciste. Retomá hoy con el Protocolo VOLVER.", url: "/" }
        : { title: "¿Cómo fue tu día?", body: "Sueño, movimiento y tiempo propio. 30 segundos.", url: "/" };
    }
    if (payload) sent += await sendTo(p.id, payload);
  }
  return json({ sent });
});
