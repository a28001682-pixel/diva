/**
 * DIVA (Digital Identity Vulnerability and Authenticity)
 * Self-contained Cloudflare Pages _worker.js + Cloudflare D1 backend.
 *
 * SETUP IN CLOUDFLARE PAGES (no build command needed):
 * 1. Create a D1 database (e.g. "diva-db") in Cloudflare Dashboard -> Workers & Pages -> D1.
 * 2. In your Cloudflare Pages project -> Settings -> Functions -> D1 database bindings:
 *    - Variable name: DB
 *    - D1 database: diva-db
 * 3. In Settings -> Environment variables, add:
 *    - ADMIN_PASSWORD = your-chosen-secret-password
 *    (Default fallback if not set: "diva-admin-2026")
 * 4. Database tables are created automatically on the first request. No SQL file needed.
 */

const DEFAULT_ADMIN_PASSWORD = "diva-admin-2026";
const DEFAULT_GROUP_CAP = 60;      // Max submissions per age group (recruit ~60 to get 50 valid)
const DEFAULT_MIN_SECONDS = 90;    // Faster completions are flagged as "fast"

/* Server-side answer key — NEVER placed in index.html */
const ANSWER_KEY = {
  S1: {
    truth: "authentic",
    why: "This roadside tea stall scene shows natural overcast lighting, consistent shadows, and everyday street textures typical of an unedited photograph."
  },
  S2: {
    truth: "ai",
    why: "This cafe image is AI-generated. Clues include overly glossy lighting, unusually symmetrical reflections in the glass window, and garbled lettering on the menu board."
  },
  S3: {
    truth: "manipulated",
    why: "This street photograph was digitally manipulated: a pedestrian in the crosswalk was cloned and flipped, and part of the sky was color-spliced."
  },
  S4: {
    truth: "authentic",
    why: "This university library table shows natural morning window light, consistent reflections on the bottle, and realistic grain typical of an authentic photo."
  }
};

const VALID_GROUPS = new Set(["18-24", "25-34"]);
const VICTIM_CODES = new Set([
  "phishing", "finfraud", "fakeprofile", "stalking", "idtheft", "deepfake", "otherfraud"
]);

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS
    }
  });
}

async function ensureSchema(db) {
  await db.batch([
    db.prepare(`
      CREATE TABLE IF NOT EXISTS responses (
        participant_id TEXT PRIMARY KEY,
        study_version TEXT,
        started_at TEXT,
        submitted_at TEXT,
        created_at TEXT DEFAULT (datetime('now')),
        age_group TEXT NOT NULL,
        gender TEXT,
        victim INTEGER NOT NULL DEFAULT 0,
        q3_json TEXT,
        q4_emotional TEXT,
        q4_safety TEXT,
        q4_trust TEXT,
        q4_confidence TEXT,
        q4_mean REAL,
        q5_json TEXT,
        q5_reported_police INTEGER,
        q5_barrier TEXT,
        s1_resp TEXT, s1_conf INTEGER, s1_correct INTEGER, s1_ms INTEGER,
        s2_resp TEXT, s2_conf INTEGER, s2_correct INTEGER, s2_ms INTEGER,
        s3_resp TEXT, s3_conf INTEGER, s3_correct INTEGER, s3_ms INTEGER,
        s4_resp TEXT, s4_conf INTEGER, s4_correct INTEGER, s4_ms INTEGER,
        order_json TEXT,
        detection_score INTEGER NOT NULL DEFAULT 0,
        unsure_count INTEGER NOT NULL DEFAULT 0,
        mean_confidence REAL,
        q8_trust INTEGER,
        q9_verify INTEGER,
        q10_reason TEXT,
        q11_outside_help TEXT,
        duration_sec INTEGER,
        flags TEXT DEFAULT '',
        device_mobile INTEGER DEFAULT 0,
        device_w INTEGER,
        device_h INTEGER,
        page_ms_json TEXT
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      )
    `)
  ]);
}

async function getSettings(db) {
  const { results } = await db.prepare("SELECT key, value FROM settings").all();
  const map = {};
  for (const r of results || []) map[r.key] = r.value;
  return {
    groupCap: Number(map.group_cap) || DEFAULT_GROUP_CAP,
    minSeconds: Number(map.min_seconds) || DEFAULT_MIN_SECONDS
  };
}

async function getGroupCounts(db) {
  const { results } = await db
    .prepare("SELECT age_group, COUNT(*) AS cnt FROM responses GROUP BY age_group")
    .all();
  const counts = { "18-24": 0, "25-34": 0 };
  for (const r of results || []) {
    if (r.age_group in counts) counts[r.age_group] = Number(r.cnt) || 0;
  }
  return counts;
}

function getAdminPassword(env) {
  return (env && env.ADMIN_PASSWORD && String(env.ADMIN_PASSWORD).trim()) || DEFAULT_ADMIN_PASSWORD;
}

function isAuthorized(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return token.length > 0 && token === getAdminPassword(env);
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function scoreSubmission(payload, minSeconds) {
  const q3 = Array.isArray(payload.q3) ? payload.q3 : [];
  const victim = q3.some((v) => VICTIM_CODES.has(v)) ? 1 : 0;

  const q4 = payload.q4 || {};
  let q4Mean = null;
  if (victim) {
    const nums = ["emotional", "safety", "trust", "confidence"]
      .map((k) => Number(q4[k]))
      .filter((n) => Number.isFinite(n) && n >= 1 && n <= 5);
    if (nums.length > 0) {
      q4Mean = round2(nums.reduce((a, b) => a + b, 0) / nums.length);
    }
  }

  const q5 = Array.isArray(payload.q5) ? payload.q5 : [];
  const q5ReportedPolice = victim ? (q5.includes("police") ? 1 : 0) : null;

  const trials = Array.isArray(payload.trials) ? payload.trials : [];
  const byStim = {};
  const debriefItems = [];
  let detectionScore = 0;
  let unsureCount = 0;
  const confs = [];

  for (const t of trials) {
    const key = ANSWER_KEY[t.stimId];
    if (!key) continue;
    const resp = String(t.response || "");
    const conf = Number(t.confidence) || 0;
    const correct = resp === key.truth ? 1 : 0;
    if (correct) detectionScore += 1;
    if (resp === "unsure") unsureCount += 1;
    if (conf >= 1 && conf <= 5) confs.push(conf);

    byStim[t.stimId] = {
      resp,
      conf,
      correct,
      ms: Number(t.ms) || 0
    };
    debriefItems.push({
      stimId: t.stimId,
      yours: resp,
      truth: key.truth,
      why: key.why,
      correct: Boolean(correct)
    });
  }

  const meanConfidence = confs.length
    ? round2(confs.reduce((a, b) => a + b, 0) / confs.length)
    : null;

  const started = Date.parse(payload.startedAt || "");
  const submitted = Date.parse(payload.submittedAt || "") || Date.now();
  const durationSec = Number.isFinite(started)
    ? Math.max(0, Math.round((submitted - started) / 1000))
    : 0;

  const flags = [];
  if (durationSec > 0 && durationSec < minSeconds) flags.push("fast");
  if (trials.length >= 4) {
    const allSameResp = trials.every((t) => t.response === trials[0].response);
    const allSameConf = trials.every((t) => Number(t.confidence) === Number(trials[0].confidence));
    if (allSameResp && allSameConf) flags.push("straightline");
  }
  if (payload.q11 === "yes") flags.push("outside_help");

  return {
    victim,
    q3,
    q4,
    q4Mean,
    q5,
    q5ReportedPolice,
    q5Barrier: victim ? (payload.q5barrier || null) : null,
    byStim,
    debriefItems,
    detectionScore,
    unsureCount,
    meanConfidence,
    durationSec,
    flags: flags.join(",")
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    // Route API requests
    if (path.startsWith("/api/")) {
      if (!env || !env.DB) {
        return jsonResponse({
          ok: false,
          error: "db_not_bound",
          message: "Cloudflare D1 database is not bound. Add a D1 binding named DB in Cloudflare Pages Settings."
        }, 500);
      }

      try {
        await ensureSchema(env.DB);

        // 1. Public quota status check
        if (path === "/api/status" && request.method === "GET") {
          const settings = await getSettings(env.DB);
          const counts = await getGroupCounts(env.DB);
          return jsonResponse({
            ok: true,
            cap: settings.groupCap,
            counts,
            full: {
              "18-24": counts["18-24"] >= settings.groupCap,
              "25-34": counts["25-34"] >= settings.groupCap
            }
          });
        }

        // 2. Public response submission
        if (path === "/api/submit" && request.method === "POST") {
          const payload = await request.json();
          const ageGroup = String(payload.ageGroup || "");
          if (!VALID_GROUPS.has(ageGroup)) {
            return jsonResponse({ ok: false, error: "invalid_age_group" }, 400);
          }

          const settings = await getSettings(env.DB);
          const counts = await getGroupCounts(env.DB);
          if (counts[ageGroup] >= settings.groupCap) {
            return jsonResponse({ ok: false, error: "group_full" }, 409);
          }

          const scored = scoreSubmission(payload, settings.minSeconds);
          const pid = String(payload.participantId || crypto.randomUUID());
          const s1 = scored.byStim.S1 || {};
          const s2 = scored.byStim.S2 || {};
          const s3 = scored.byStim.S3 || {};
          const s4 = scored.byStim.S4 || {};
          const dev = payload.device || {};

          await env.DB.prepare(`
            INSERT OR REPLACE INTO responses (
              participant_id, study_version, started_at, submitted_at,
              age_group, gender, victim, q3_json,
              q4_emotional, q4_safety, q4_trust, q4_confidence, q4_mean,
              q5_json, q5_reported_police, q5_barrier,
              s1_resp, s1_conf, s1_correct, s1_ms,
              s2_resp, s2_conf, s2_correct, s2_ms,
              s3_resp, s3_conf, s3_correct, s3_ms,
              s4_resp, s4_conf, s4_correct, s4_ms,
              order_json, detection_score, unsure_count, mean_confidence,
              q8_trust, q9_verify, q10_reason, q11_outside_help,
              duration_sec, flags, device_mobile, device_w, device_h, page_ms_json
            ) VALUES (
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?, ?,
              ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?, ?, ?
            )
          `).bind(
            pid,
            String(payload.studyVersion || "v2.0"),
            String(payload.startedAt || ""),
            String(payload.submittedAt || new Date().toISOString()),
            ageGroup,
            String(payload.gender || ""),
            scored.victim,
            JSON.stringify(scored.q3),
            scored.q4.emotional ?? null,
            scored.q4.safety ?? null,
            scored.q4.trust ?? null,
            scored.q4.confidence ?? null,
            scored.q4Mean,
            JSON.stringify(scored.q5),
            scored.q5ReportedPolice,
            scored.q5Barrier,
            s1.resp ?? null, s1.conf ?? null, s1.correct ?? null, s1.ms ?? null,
            s2.resp ?? null, s2.conf ?? null, s2.correct ?? null, s2.ms ?? null,
            s3.resp ?? null, s3.conf ?? null, s3.correct ?? null, s3.ms ?? null,
            s4.resp ?? null, s4.conf ?? null, s4.correct ?? null, s4.ms ?? null,
            JSON.stringify(payload.order || []),
            scored.detectionScore,
            scored.unsureCount,
            scored.meanConfidence,
            Number(payload.q8) || null,
            Number(payload.q9) || null,
            String(payload.q10 || ""),
            String(payload.q11 || ""),
            scored.durationSec,
            scored.flags,
            dev.mobile ? 1 : 0,
            Number(dev.w) || null,
            Number(dev.h) || null,
            JSON.stringify(payload.pageMs || {})
          ).run();

          return jsonResponse({
            ok: true,
            participantId: pid,
            score: scored.detectionScore,
            items: scored.debriefItems
          });
        }

        // 3. Admin login check
        if (path === "/api/admin/login" && request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          if (String(body.password || "") === getAdminPassword(env)) {
            return jsonResponse({ ok: true });
          }
          return jsonResponse({ ok: false, error: "unauthorized" }, 401);
        }

        // 4. Protected Admin routes
        if (path.startsWith("/api/admin/")) {
          if (!isAuthorized(request, env)) {
            return jsonResponse({ ok: false, error: "unauthorized" }, 401);
          }

          if (path === "/api/admin/data" && request.method === "GET") {
            const settings = await getSettings(env.DB);
            const { results } = await env.DB
              .prepare("SELECT * FROM responses ORDER BY submitted_at DESC")
              .all();
            return jsonResponse({
              ok: true,
              settings,
              answerKey: ANSWER_KEY,
              responses: results || []
            });
          }

          if (path === "/api/admin/settings" && request.method === "PUT") {
            const body = await request.json().catch(() => ({}));
            const cap = Math.max(1, Math.min(5000, Number(body.groupCap) || DEFAULT_GROUP_CAP));
            const minSec = Math.max(0, Math.min(3600, Number(body.minSeconds) || DEFAULT_MIN_SECONDS));
            await env.DB.batch([
              env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('group_cap', ?)").bind(String(cap)),
              env.DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('min_seconds', ?)").bind(String(minSec))
            ]);
            return jsonResponse({ ok: true, settings: { groupCap: cap, minSeconds: minSec } });
          }

          if (path.startsWith("/api/admin/responses/") && request.method === "DELETE") {
            const id = decodeURIComponent(path.replace("/api/admin/responses/", ""));
            await env.DB.prepare("DELETE FROM responses WHERE participant_id = ?").bind(id).run();
            return jsonResponse({ ok: true, deleted: id });
          }
        }

        return jsonResponse({ ok: false, error: "not_found" }, 404);
      } catch (err) {
        return jsonResponse({ ok: false, error: "server_error", message: String(err.message || err) }, 500);
      }
    }

    // Serve static files from Cloudflare Pages (index.html, admin.html, s1.jpg–s4.jpg)
    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return jsonResponse({
      ok: true,
      service: "DIVA Cloudflare Worker API",
      endpoints: ["/api/status", "/api/submit", "/api/admin/login", "/api/admin/data"]
    });
  }
};
