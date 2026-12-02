export default {
    async fetch(req, env) {
        const h = {
            "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
            "Content-Type": "text/plain",
            "Cache-Control": "no-store",
        };
        if (req.method === "OPTIONS") return new Response(null, { headers: h });
        if (new URL(req.url).pathname !== "/hit") return new Response("nope", { status: 404 });

        const ip = req.headers.get("CF-Connecting-IP") ?? "";
        const ua = req.headers.get("User-Agent") ?? "";
        const day = new Date().toISOString().slice(0, 10);
        // salt includes the day, so hashes can't be linked across days
        const buf = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(env.SALT + day + ip + ua)
        );
        const hash = [...new Uint8Array(buf)]
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");

        // drop yesterday's and older hashes
        await env.DB.prepare("DELETE FROM seen WHERE day < ?").bind(day).run();
        const ins = await env.DB.prepare("INSERT OR IGNORE INTO seen(hash, day) VALUES (?, ?)").bind(hash, day).run();
        if (ins.meta.changes > 0) {
            await env.DB.prepare("UPDATE counter SET total = total + 1 WHERE id = 1").run();
        }
        const { n } = await env.DB.prepare("SELECT total AS n FROM counter WHERE id = 1").first();
        // Add offset from the old counter
        return new Response(String(n + Number(env.BASE ?? 0)), { headers: h });
    },
};