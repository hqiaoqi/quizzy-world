// Redeploy after configuring admin bootstrap secret
const ALLOWED_ORIGIN = "https://quizzy-world.pages.dev";
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 100000

function json(data, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
      "Cache-Control": "no-store",
      "Vary": "Origin"
    }
  });
}

function getOrigin(request) {
  const origin = request.headers.get("Origin");
  return origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN;
}

function parseJson(value, fallback = null) {
  if (!value) return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(
    normalized + "=".repeat((4 - normalized.length % 4) % 4)
  );
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function constantTimeEqual(a, b) {
  const aa = new TextEncoder().encode(String(a));
  const bb = new TextEncoder().encode(String(b));

  let diff = aa.length ^ bb.length;
  const length = Math.max(aa.length, bb.length);

  for (let i = 0; i < length; i++) {
    diff |= (aa[i] || 0) ^ (bb[i] || 0);
  }

  return diff === 0;
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return base64Url(new Uint8Array(digest));
}

async function hashPassword(
  password,
  salt = crypto.getRandomValues(new Uint8Array(16))
) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${PBKDF2_ITERATIONS}$${base64Url(salt)}$${base64Url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");

  if (parts.length !== 4 || parts[0] !== "pbkdf2") {
    return false;
  }

  const iterations = Number(parts[1]);

  if (
    !Number.isInteger(iterations) ||
    iterations < 100000 ||
    iterations > 1000000
  ) {
    return false;
  }

  const salt = fromBase64Url(parts[2]);
  const expected = parts[3];

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return constantTimeEqual(
    base64Url(new Uint8Array(bits)),
    expected
  );
}

async function readBody(request, maxLength = 12000) {
  const length = Number(request.headers.get("Content-Length") || 0);

  if (length > maxLength) {
    throw new Error("Request body too large");
  }

  const body = await request.json();

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("Invalid JSON body");
  }

  return body;
}

function validEmail(email) {
  return (
    typeof email === "string" &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  );
}

async function createSession(env, adminId) {
  const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const token = base64Url(tokenBytes);
  const tokenHash = await sha256(token);

  const expiresAt =
    Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;

  await env.DB.prepare(`
    INSERT INTO admin_sessions
      (admin_user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, ?, datetime('now'))
  `)
    .bind(adminId, tokenHash, expiresAt)
    .run();

  return {
    token,
    expires_at: expiresAt
  };
}

async function authenticateAdmin(request, env) {
  const header = request.headers.get("Authorization") || "";
  const match = header.match(/^Bearer ([A-Za-z0-9_-]{40,60})$/);

  if (!match) return null;

  const tokenHash = await sha256(match[1]);

  const row = await env.DB.prepare(`
    SELECT
      a.id,
      a.email,
      a.role,
      s.id AS session_id
    FROM admin_sessions s
    INNER JOIN admin_users a
      ON a.id = s.admin_user_id
    WHERE
      s.token_hash = ?
      AND s.expires_at > ?
      AND a.is_active = 1
    LIMIT 1
  `)
    .bind(tokenHash, Math.floor(Date.now() / 1000))
    .first();

  return row || null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const origin = getOrigin(request);

    if (
      request.headers.get("Origin") &&
      request.headers.get("Origin") !== ALLOWED_ORIGIN
    ) {
      return json({ error: "Origin not allowed" }, 403, ALLOWED_ORIGIN);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": origin,
          "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    try {
      if (!env.DB) {
        return json({ error: "D1 binding DB not found" }, 500, origin);
      }
// 檢查管理員初始化設定
if (
  path === "/api/admin/bootstrap-status" &&
  request.method === "GET"
) {
  return json({
    success: true,
    configured: Boolean(env.ADMIN_BOOTSTRAP_SECRET)
  }, 200, origin);
}
      // 初始化第一個管理員
      if (
        path === "/api/admin/bootstrap" &&
        request.method === "POST"
      ) {
        if (!env.ADMIN_BOOTSTRAP_SECRET) {
          return json(
            { error: "Admin bootstrap is not configured" },
            503,
            origin
          );
        }

        const body = await readBody(request);
        const suppliedSecret = String(body.bootstrap_secret || "");

        if (
          !constantTimeEqual(
            suppliedSecret,
            env.ADMIN_BOOTSTRAP_SECRET
          )
        ) {
          return json({ error: "Unauthorized" }, 401, origin);
        }

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!validEmail(email)) {
          return json({ error: "Invalid email" }, 400, origin);
        }

        if (password.length < 14 || password.length > 128) {
          return json(
            { error: "Password must be 14 to 128 characters" },
            400,
            origin
          );
        }

        const count = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM admin_users"
        ).first();

        if (Number(count?.total || 0) !== 0) {
          return json(
            { error: "Bootstrap is closed because an admin already exists" },
            409,
            origin
          );
        }

        const passwordHash = await hashPassword(password);

        const inserted = await env.DB.prepare(`
          INSERT INTO admin_users
            (email, password_hash, role, is_active, created_at)
          SELECT ?, ?, 'admin', 1, datetime('now')
          WHERE NOT EXISTS (
            SELECT 1 FROM admin_users
          )
        `)
          .bind(email, passwordHash)
          .run();

        if (!inserted.meta?.changes) {
          return json(
            { error: "Bootstrap already completed" },
            409,
            origin
          );
        }

        const admin = await env.DB.prepare(`
          SELECT id, email, role
          FROM admin_users
          WHERE email = ?
          LIMIT 1
        `)
          .bind(email)
          .first();

        return json({ success: true, admin }, 201, origin);
      }

      // 管理員登入
      if (
        path === "/api/admin/login" &&
        request.method === "POST"
      ) {
        const body = await readBody(request);

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!validEmail(email) || !password || password.length > 128) {
          return json(
            { error: "Invalid email or password" },
            400,
            origin
          );
        }

        const admin = await env.DB.prepare(`
          SELECT id, email, password_hash, role, is_active
          FROM admin_users
          WHERE email = ?
          LIMIT 1
        `)
          .bind(email)
          .first();

        const valid =
          admin &&
          admin.is_active === 1 &&
          await verifyPassword(password, admin.password_hash);

        if (!valid) {
          return json(
            { error: "Invalid email or password" },
            401,
            origin
          );
        }

        await env.DB.prepare(`
          UPDATE admin_users
          SET last_login_at = datetime('now')
          WHERE id = ?
        `)
          .bind(admin.id)
          .run();

        const session = await createSession(env, admin.id);

        return json(
          {
            success: true,
            admin: {
              id: admin.id,
              email: admin.email,
              role: admin.role
            },
            ...session
          },
          200,
          origin
        );
      }

      // 查詢目前登入的管理員
      if (
        path === "/api/admin/me" &&
        request.method === "GET"
      ) {
        const admin = await authenticateAdmin(request, env);

        if (!admin) {
          return json({ error: "Unauthorized" }, 401, origin);
        }

        return json(
          {
            success: true,
            admin: {
              id: admin.id,
              email: admin.email,
              role: admin.role
            }
          },
          200,
          origin
        );
      }

      // 管理員登出
      if (
        path === "/api/admin/logout" &&
        request.method === "POST"
      ) {
        const header = request.headers.get("Authorization") || "";
        const match = header.match(/^Bearer ([A-Za-z0-9_-]{40,60})$/);

        if (match) {
          await env.DB.prepare(`
            DELETE FROM admin_sessions
            WHERE token_hash = ?
          `)
            .bind(await sha256(match[1]))
            .run();
        }

        return json({ success: true }, 200, origin);
      }


      // AI 自動生成測驗內容（需設定 OPENAI_API_KEY secret）
      if (path === "/api/admin/generate-quiz" && request.method === "POST") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") return json({ error: "Unauthorized" }, 401, origin);
        if (!env.OPENAI_API_KEY) return json({ error: "Worker 尚未設定 OPENAI_API_KEY secret。" }, 503, origin);
        const body = await readBody(request);
        const title = String(body.title || "").trim();
        const category = String(body.category || "personality");
        if (!title || title.length > 80 || !["personality","love","emotion","subconscious","career","social","fun"].includes(category)) return json({ error: "測驗名稱或分類不正確。" }, 400, origin);
        const categoryNames = {personality:"人格性格",love:"愛情關係",emotion:"情緒心理",subconscious:"潛意識",career:"職涯天賦",social:"人際關係",fun:"趣味娛樂"};
        const prompt = `請為 Quizzy World 心理測驗網站創作一份完整的繁體中文娛樂性心理測驗。測驗名稱：${title}。分類：${categoryNames[category]}。請生成簡介、6題單選題（每題4個選項），以及4種結果。每題選項的順序要對應四種結果類型（A=結果1、B=結果2、C=結果3、D=結果4），各題的選項需有趣、自然、不直接透露結果。結果描述要有辨識度、適合社群分享。輸出純JSON，格式為 {"description":"簡介","questions":[{"text":"題目","options":["選項A","選項B","選項C","選項D"]}],"results":[{"title":"結果名稱","description":"結果描述"}]}。不要附加任何JSON以外文字。`;
        const aiResponse = await fetch("https://api.openai.com/v1/chat/completions", {
          method: "POST",
          headers: {"Authorization":"Bearer "+env.OPENAI_API_KEY,"Content-Type":"application/json"},
          body: JSON.stringify({model:env.OPENAI_MODEL||"gpt-4.1-mini",temperature:0.8,response_format:{type:"json_object"},messages:[{role:"system",content:"你是專業的心理測驗內容設計師，遵循要求並只輸出有效JSON。內容適合一般使用者，不作診斷或醫療判斷。"},{"role":"user",content:prompt}]})
        });
        if (!aiResponse.ok) return json({error:"AI 服務呼叫失敗："+aiResponse.status},502,origin);
        const aiData = await aiResponse.json();
        let generated;
        try { generated = JSON.parse(aiData.choices?.[0]?.message?.content || "{}"); } catch { return json({error:"AI 回傳內容格式無法解析。"},502,origin); }
        if (!generated.description || !Array.isArray(generated.questions) || generated.questions.length !== 7 || generated.questions.some(q=>!q.text||!Array.isArray(q.options)||q.options.length!==4) || !Array.isArray(generated.results)||generated.results.length!==4||generated.results.some(r=>!r.title||!r.description)) return json({error:"AI 生成內容不完整，請再試一次。"},502,origin);
        return json({success:true,data:generated},200,origin);
      }

      // 管理後台：新增測驗（6 題、每題 4 選項、4 組結果）
      // 管理後台：批次匯入測驗。每筆以 D1 batch 原子寫入，重送時依 slug/標題跳過已存在資料。
      if (path === "/api/admin/quizzes/batch" && request.method === "POST") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") return json({ error: "Unauthorized" }, 401, origin);

        const body = await readBody(request, 100000);
        const quizzes = Array.isArray(body.quizzes) ? body.quizzes : [];
        if (!quizzes.length || quizzes.length > 20) {
          return json({ error: "每次需提供 1–20 個測驗" }, 400, origin);
        }

        const categories = ["personality","love","emotion","subconscious","career","social","fun"];
        const slugs = new Set();
        const titles = new Set();
        for (const quiz of quizzes) {
          const title = String(quiz.title || "").trim();
          const slug = String(quiz.slug || "").trim().toLowerCase();
          const categoryId = String(quiz.category_id || "").trim();
          const description = String(quiz.description || "").trim();
          const coverImage = String(quiz.cover_image || "").trim();
          const questions = Array.isArray(quiz.questions) ? quiz.questions : [];
          const results = Array.isArray(quiz.results) ? quiz.results : [];
          const titleKey = title.toLocaleLowerCase();

          if (!title || title.length > 80 || !description || description.length > 300) {
            return json({ error: "測驗名稱或簡介格式不正確" }, 400, origin);
          }
          if (!/^[a-z0-9-]{3,80}$/.test(slug) || slugs.has(slug)) {
            return json({ error: "Slug 格式錯誤或批次內重複" }, 400, origin);
          }
          if (titles.has(titleKey)) return json({ error: "批次內有重複的測驗名稱" }, 400, origin);
          if (!categories.includes(categoryId)) return json({ error: "請選擇有效的測驗分類" }, 400, origin);
          if (!/^\/assets\/[a-z0-9/_-]+\.(?:png|jpe?g|webp|svg)$/i.test(coverImage)) {
            return json({ error: "封面需使用網站內的圖片路徑" }, 400, origin);
          }
          if (questions.length !== 7 || results.length !== 4) {
            return json({ error: "每個測驗必須有 7 題與 4 組結果" }, 400, origin);
          }
          for (const question of questions) {
            if (!String(question.text || "").trim() || !Array.isArray(question.options) ||
                question.options.length !== 4 || question.options.some(option => !String(option || "").trim())) {
              return json({ error: "每題都必須填寫題目與 4 個選項" }, 400, origin);
            }
          }
          if (results.some(result => !String(result.title || "").trim() ||
              !String(result.description || "").trim())) {
            return json({ error: "請完整填寫 4 組結果名稱與描述" }, 400, origin);
          }
          slugs.add(slug);
          titles.add(titleKey);
        }

        const created = [];
        const skipped = [];
        for (const quiz of quizzes) {
          const slug = String(quiz.slug).trim().toLowerCase();
          const title = String(quiz.title).trim();
          const existing = await env.DB.prepare(`
            SELECT q.slug, qt.title FROM quizzes q
            LEFT JOIN quiz_translations qt ON qt.quiz_id = q.id AND qt.language = 'zh-TW'
            WHERE q.slug = ? OR LOWER(qt.title) = LOWER(?) LIMIT 1
          `).bind(slug, title).first();

          if (existing) {
            if (existing.slug === slug) {
              await env.DB.prepare(`
                UPDATE quiz_translations
                SET title = ?, description = ?
                WHERE quiz_id = (SELECT id FROM quizzes WHERE slug = ?)
                  AND language = 'zh-TW'
              `).bind(title, String(quiz.description).trim(), slug).run();
              skipped.push({ slug, title, reason: "updated_existing" });
            } else {
              skipped.push({ slug, title, reason: "title_exists" });
            }
            continue;
          }

          // Resolve incoming category slug to the numeric D1 category ID.
          const categoryRow = await env.DB.prepare("SELECT id FROM categories WHERE slug = ? LIMIT 1")
            .bind(String(quiz.category_id).trim()).first();
          if (!categoryRow) {
            const categoryList = await env.DB.prepare("SELECT id, slug FROM categories").all();
            return json({
              success: false,
              error: "分類 slug 不存在於資料庫",
              failed_slug: slug,
              incoming_category_id: quiz.category_id,
              available_categories: (categoryList.results || []).map(row => ({ id: row.id, slug: row.slug })),
              created_count: created.length,
              created,
              skipped
            }, 400, origin);
          }

          const statements = [];
          statements.push(env.DB.prepare(`
            INSERT INTO quizzes
              (slug, category_id, cover_image, status, is_featured, scoring_config_json)
            VALUES (?, ?, ?, ?, 0, ?)
          `).bind(
            slug, categoryRow.id, quiz.cover_image,
            quiz.status === "draft" ? "draft" : "published",
            JSON.stringify({ answer_index_to_result_index: [0,1,2,3] })
          ));
          statements.push(env.DB.prepare(`
            INSERT INTO quiz_translations
              (quiz_id, language, title, description, instructions)
            VALUES ((SELECT id FROM quizzes WHERE slug = ?), 'zh-TW', ?, ?, ?)
          `).bind(slug, title, String(quiz.description).trim(), "選擇最符合你的答案，完成所有題目後查看結果。"));

          for (let qi = 0; qi < 7; qi++) {
            const question = quiz.questions[qi];
            statements.push(env.DB.prepare(`
              INSERT INTO questions (quiz_id, question_order, question_type, is_required)
              VALUES ((SELECT id FROM quizzes WHERE slug = ?), ?, 'single_choice', 1)
            `).bind(slug, qi + 1));
            statements.push(env.DB.prepare(`
              INSERT INTO question_translations (question_id, language, question_text)
              VALUES ((SELECT id FROM questions WHERE quiz_id = (SELECT id FROM quizzes WHERE slug = ?) AND question_order = ?), 'zh-TW', ?)
            `).bind(slug, qi + 1, String(question.text).trim()));

            for (let oi = 0; oi < 4; oi++) {
              const option = String(question.options[oi]).trim();
              statements.push(env.DB.prepare(`
                INSERT INTO options (question_id, option_order, label_zh, label_en, score_key, score_value)
                VALUES ((SELECT id FROM questions WHERE quiz_id = (SELECT id FROM quizzes WHERE slug = ?) AND question_order = ?), ?, ?, ?, ?, ?)
              `).bind(slug, qi + 1, oi + 1, option, option, String(oi), 0));
            }
          }

          for (let ri = 0; ri < 4; ri++) {
            const result = quiz.results[ri];
            statements.push(env.DB.prepare(`
              INSERT INTO results (quiz_id, result_key, criteria_json, result_order)
              VALUES ((SELECT id FROM quizzes WHERE slug = ?), ?, ?, ?)
            `).bind(slug, `type-${ri + 1}`, JSON.stringify({ answer_index: ri }), ri + 1));
            statements.push(env.DB.prepare(`
              INSERT INTO result_translations (result_id, language, title, description, advice)
              VALUES ((SELECT id FROM results WHERE quiz_id = (SELECT id FROM quizzes WHERE slug = ?) AND result_order = ?), 'zh-TW', ?, ?, '')
            `).bind(slug, ri + 1, String(result.title).trim(), String(result.description).trim()));
          }

          try {
            await env.DB.batch(statements);
          } catch (dbError) {
            console.error("Batch quiz import failed for slug:", slug, dbError);
            return json({
              success: false,
              error: "資料庫寫入失敗",
              failed_slug: slug,
              detail: String(dbError?.message || dbError || "Unknown D1 error").slice(0, 300),
              incoming_category_id: quiz.category_id,
              category_ids: (await env.DB.prepare("SELECT id FROM categories").all().catch(() => ({results:[]}))).results.map(row => row.id),
              foreign_keys: {
                quizzes: (await env.DB.prepare("PRAGMA foreign_key_list(quizzes)").all().catch(() => ({results:[]}))).results,
                quiz_translations: (await env.DB.prepare("PRAGMA foreign_key_list(quiz_translations)").all().catch(() => ({results:[]}))).results,
                questions: (await env.DB.prepare("PRAGMA foreign_key_list(questions)").all().catch(() => ({results:[]}))).results,
                question_translations: (await env.DB.prepare("PRAGMA foreign_key_list(question_translations)").all().catch(() => ({results:[]}))).results,
                options: (await env.DB.prepare("PRAGMA foreign_key_list(options)").all().catch(() => ({results:[]}))).results,
                results: (await env.DB.prepare("PRAGMA foreign_key_list(results)").all().catch(() => ({results:[]}))).results,
                result_translations: (await env.DB.prepare("PRAGMA foreign_key_list(result_translations)").all().catch(() => ({results:[]}))).results
              },
              created_count: created.length,
              created,
              skipped
            }, 500, origin);
          }
          created.push({ slug, title });
        }

        return json({
          success: true,
          requested: quizzes.length,
          created_count: created.length,
          skipped_count: skipped.length,
          created,
          skipped
        }, 200, origin);
      }

      if (path === "/api/admin/quizzes" && request.method === "POST") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") {
          return json({ error: "Unauthorized" }, 401, origin);
        }

        const body = await readBody(request);
        const title = String(body.title || "").trim();
        const description = String(body.description || "").trim();
        const categoryId = String(body.category_id || "").trim();
        const coverImage = String(body.cover_image || "✨").trim();
        const status = body.status === "published" ? "published" : "draft";
        const slug = String(body.slug || `quiz-${Date.now()}`).trim().toLowerCase();
        const questions = Array.isArray(body.questions) ? body.questions : [];
        const results = Array.isArray(body.results) ? body.results : [];

        if (!title || title.length > 80 || !description || description.length > 300) {
          return json({ error: "測驗名稱或簡介格式不正確" }, 400, origin);
        }
        if (!/^[a-z0-9-]{3,80}$/.test(slug)) {
          return json({ error: "Slug 僅能使用小寫英文、數字與連字號（3–80 字元）" }, 400, origin);
        }
        if (!["personality","love","emotion","subconscious","career","social","fun"].includes(categoryId)) {
          return json({ error: "請選擇有效的測驗分類" }, 400, origin);
        }
        if (questions.length !== 7 || results.length !== 4) {
          return json({ error: "目前版本需要 7 題與 4 組結果" }, 400, origin);
        }
        for (const q of questions) {
          if (!String(q.text || "").trim() || !Array.isArray(q.options) || q.options.length !== 4 ||
              q.options.some(v => !String(v || "").trim())) {
            return json({ error: "每題都必須填寫題目與 4 個選項" }, 400, origin);
          }
        }
        if (results.some(r => !String(r.title || "").trim() || !String(r.description || "").trim())) {
          return json({ error: "請完整填寫 4 組結果名稱與描述" }, 400, origin);
        }

        const insertedQuiz = await env.DB.prepare(`
          INSERT INTO quizzes
            (slug, category_id, cover_image, status, is_featured, scoring_config_json)
          VALUES (?, ?, ?, ?, 0, ?)
        `).bind(
          slug, categoryId, coverImage, status,
          JSON.stringify({ answer_index_to_result_index: [0,1,2,3] })
        ).run();

        const quizId = insertedQuiz.meta?.last_row_id;
        if (!quizId) throw new Error("Quiz insert did not return an ID");

        await env.DB.prepare(`
          INSERT INTO quiz_translations
            (quiz_id, language, title, description, instructions)
          VALUES (?, 'zh-TW', ?, ?, ?)
        `).bind(quizId, title, description, "選擇最符合你的答案，完成所有題目後查看結果。").run();

        for (let qi = 0; qi < questions.length; qi++) {
          const q = questions[qi];
          const insertedQuestion = await env.DB.prepare(`
            INSERT INTO questions (quiz_id, question_order, question_type, is_required)
            VALUES (?, ?, 'single_choice', 1)
          `).bind(quizId, qi + 1).run();

          const questionId = insertedQuestion.meta?.last_row_id;
          if (!questionId) throw new Error("Question insert did not return an ID");

          await env.DB.prepare(`
            INSERT INTO question_translations (question_id, language, question_text)
            VALUES (?, 'zh-TW', ?)
          `).bind(questionId, String(q.text).trim()).run();

          for (let oi = 0; oi < 4; oi++) {
            await env.DB.prepare(`
              INSERT INTO options
                (question_id, option_order, label_zh, label_en, score_key, score_value)
              VALUES (?, ?, ?, ?, ?, ?)
            `).bind(
              questionId, oi + 1, String(q.options[oi]).trim(),
              String(q.options[oi]).trim(), String(oi), 0
            ).run();
          }
        }

        for (let ri = 0; ri < results.length; ri++) {
          const r = results[ri];
          const insertedResult = await env.DB.prepare(`
            INSERT INTO results (quiz_id, result_key, criteria_json, result_order)
            VALUES (?, ?, ?, ?)
          `).bind(
            quizId, `type-${ri + 1}`,
            JSON.stringify({ answer_index: ri }), ri + 1
          ).run();

          const resultId = insertedResult.meta?.last_row_id;
          if (!resultId) throw new Error("Result insert did not return an ID");

          await env.DB.prepare(`
            INSERT INTO result_translations
              (result_id, language, title, description, advice)
            VALUES (?, 'zh-TW', ?, ?, ?)
          `).bind(
            resultId, String(r.title).trim(),
            String(r.description).trim(), ""
          ).run();
        }

        return json({
          success: true,
          message: status === "published" ? "測驗已建立並發布" : "測驗已儲存為草稿",
          data: { id: quizId, slug, status }
        }, 201, origin);
      }


      // 管理後台：匯出完整測驗資料（題目、選項與結果），供封面與結果圖卡製作使用
      if (path === "/api/admin/export-results" && request.method === "GET") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") {
          return json({ error: "Unauthorized" }, 401, origin);
        }

        const quizzes = await env.DB.prepare(`
          SELECT q.id AS quiz_id, q.slug, qt.title AS quiz_title,
            qt.description AS quiz_description
          FROM quizzes q
          LEFT JOIN quiz_translations qt
            ON qt.quiz_id = q.id AND qt.language = 'zh-TW'
          ORDER BY q.id
        `).all();

        const data = [];
        for (const quiz of (quizzes.results || [])) {
          const questions = await env.DB.prepare(`
            SELECT q.id AS question_id, q.question_order,
              qt.question_text
            FROM questions q
            LEFT JOIN question_translations qt
              ON qt.question_id = q.id AND qt.language = 'zh-TW'
            WHERE q.quiz_id = ?
            ORDER BY q.question_order
          `).bind(quiz.quiz_id).all();

          const options = await env.DB.prepare(`
            SELECT o.id AS option_id, o.question_id, o.option_order,
              o.label_zh, o.label_en
            FROM options o
            INNER JOIN questions q ON q.id = o.question_id
            WHERE q.quiz_id = ?
            ORDER BY q.question_order, o.option_order
          `).bind(quiz.quiz_id).all();

          const results = await env.DB.prepare(`
            SELECT r.id AS result_id, r.result_order,
              rt.title AS result_title, rt.description AS result_description,
              rt.advice AS result_advice
            FROM results r
            LEFT JOIN result_translations rt
              ON rt.result_id = r.id AND rt.language = 'zh-TW'
            WHERE r.quiz_id = ?
            ORDER BY r.result_order
          `).bind(quiz.quiz_id).all();

          data.push({
            ...quiz,
            questions: questions.results || [],
            options: options.results || [],
            results: results.results || []
          });
        }
        return json({ success: true, data }, 200, origin);
      }

      // 社群心理測驗投稿：存入 D1 並可選擇透過 Resend 通知管理員
      if (path === "/api/submissions" && request.method === "POST") {
        const body = await readBody(request);
        const title = String(body.title || "").trim();
        const detail = String(body.detail || "").trim();
        const email = String(body.email || "").trim();
        if (!title || title.length > 120 || !detail || detail.length > 2000 || (email && !validEmail(email))) {
          return json({ error: "投稿內容格式不正確" }, 400, origin);
        }
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS quiz_submissions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, detail TEXT NOT NULL,
          email TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')), status TEXT NOT NULL DEFAULT 'new'
        )`).run();
        const saved = await env.DB.prepare("INSERT INTO quiz_submissions (title,detail,email) VALUES (?,?,?)").bind(title,detail,email||null).run();
        let notified = false;
        let notificationStatus = "not_configured";
        const missingEmailConfig = [];
        if (!env.RESEND_API_KEY) missingEmailConfig.push("RESEND_API_KEY");
        if (!env.RESEND_FROM) missingEmailConfig.push("RESEND_FROM");
        if (missingEmailConfig.length) {
          console.error("submission_email_not_configured", {
            submissionId: saved.meta?.last_row_id,
            missing: missingEmailConfig
          });
        } else {
          try {
            const mail = await fetch("https://api.resend.com/emails", {
              method:"POST", headers:{"Authorization":"Bearer "+env.RESEND_API_KEY,"Content-Type":"application/json"},
              body:JSON.stringify({from:env.RESEND_FROM,to:[env.RESEND_TO || "qiao7602@gmail.com"],subject:"[Quizzy World 投稿] "+title,
                text:"投稿："+title+"\n\n內容：\n"+detail+"\n\nEmail："+(email||"未提供")+"\n\n投稿已存入網站資料庫。" })
            });
            notified = mail.ok;
            notificationStatus = mail.ok ? "sent" : "failed";
            if (!mail.ok) {
              const errorText = (await mail.text()).slice(0, 500);
              console.error("submission_email_api_error", {
                submissionId: saved.meta?.last_row_id,
                status: mail.status,
                response: errorText
              });
            }
          } catch (error) {
            notificationStatus = "failed";
            console.error("submission_email_request_failed", {
              submissionId: saved.meta?.last_row_id,
              message: error instanceof Error ? error.message : String(error)
            });
          }
        }
        return json({success:true,id:saved.meta?.last_row_id,notified,notificationStatus},201,origin);
      }

      if (path === "/api/admin/submissions" && request.method === "DELETE") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") return json({error:"Unauthorized"},401,origin);
        const body = await readBody(request);
        const id = Number(body.id);
        if (!Number.isInteger(id) || id <= 0) return json({error:"投稿 ID 不正確"},400,origin);
        const result = await env.DB.prepare("DELETE FROM quiz_submissions WHERE id = ?").bind(id).run();
        if (!result.meta?.changes) return json({error:"找不到投稿"},404,origin);
        return json({success:true},200,origin);
      }

      if (path === "/api/admin/submissions" && request.method === "GET") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") return json({error:"Unauthorized"},401,origin);
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS quiz_submissions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, detail TEXT NOT NULL,
          email TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')), status TEXT NOT NULL DEFAULT 'new'
        )`).run();
        const rows = await env.DB.prepare("SELECT id,title,detail,email,created_at,status FROM quiz_submissions ORDER BY id DESC LIMIT 200").all();
        return json({success:true,data:rows.results||[]},200,origin);
      }

      // 公開：完成測驗，累積全站參與人次
      const completionMatch = path.match(/^\/api\/quizzes\/([^/]+)\/complete$/);
      if (completionMatch && request.method === "POST") {
        const slug = decodeURIComponent(completionMatch[1]);
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS quiz_play_stats (quiz_id INTEGER PRIMARY KEY, plays INTEGER NOT NULL DEFAULT 0)`).run();
        const quiz = await env.DB.prepare("SELECT id FROM quizzes WHERE slug = ? AND status = 'published' LIMIT 1").bind(slug).first();
        if (!quiz) return json({ error: "Quiz not found" }, 404, origin);
        await env.DB.prepare("INSERT INTO quiz_play_stats (quiz_id, plays) VALUES (?, 1) ON CONFLICT(quiz_id) DO UPDATE SET plays = plays + 1").bind(quiz.id).run();
        const updated = await env.DB.prepare("SELECT plays FROM quiz_play_stats WHERE quiz_id = ?").bind(quiz.id).first();
        return json({ success: true, plays: Number(updated?.plays || 0) }, 200, origin);
      }

      // 管理員專用：只修復測驗 A（slug=soul-type）的結果文字，不修改 planet-resident 或其他測驗。
      if (path === "/api/admin/quizzes/soul-type/repair-results" && request.method === "POST") {
        const admin = await authenticateAdmin(request, env);
        if (!admin || admin.role !== "admin") return json({ error: "Unauthorized" }, 401, origin);

        const quiz = await env.DB.prepare(`
          SELECT q.id, qt.title
          FROM quizzes q
          LEFT JOIN quiz_translations qt ON qt.quiz_id = q.id AND qt.language = 'zh-TW'
          WHERE q.slug = 'soul-type'
          LIMIT 1
        `).first();
        if (!quiz || quiz.title !== "如果你的靈魂住在一個星球，那會是哪裡？") {
          return json({ error: "測驗 A 未通過 slug 與標題確認，未修改資料。" }, 409, origin);
        }

        const current = await env.DB.prepare(`
          SELECT r.result_order, rt.title
          FROM results r
          LEFT JOIN result_translations rt ON rt.result_id = r.id AND rt.language = 'zh-TW'
          WHERE r.quiz_id = ?
          ORDER BY r.result_order
        `).bind(quiz.id).all();
        const rows = current.results || [];
        const currentTitles = rows.map(row => row.title);
        const previousTitles = ["星際探索者", "月光觀察家", "陽光行動派", "夢境創造家"];
        const targetTitles = ["月光觀察員", "雲海漫遊家", "星際外交官", "軌道工程師"];
        if (rows.length !== 4 || rows.some((row, index) => Number(row.result_order) !== index || !row.title)) {
          return json({ error: "測驗 A 結果資料未符合預期的 0–3 順序，未修改資料。" }, 409, origin);
        }
        const alreadyFixed = targetTitles.every((title, index) => currentTitles[index] === title);
        if (!alreadyFixed && !previousTitles.every((title, index) => currentTitles[index] === title)) {
          return json({ error: "測驗 A 的結果已與預期資料不同，為避免覆蓋其他修改，未寫入。" }, 409, origin);
        }

        const targetResults = [
          { title: "月光觀察員", description: "你習慣先看、先感受，再找到適合自己的方向。細心是優勢；有些答案得走出去才會出現，不必等到全部想透。" },
          { title: "雲海漫遊家", description: "你喜歡帶著好奇走進新的風景，常能從旅程中發現意想不到的可能。保留一點休息與停留，讓每段探索都成為自己的故事。" },
          { title: "星際外交官", description: "你擅長在交流中建立連結，願意理解不同星球的想法。溫暖的溝通是你的天賦，也記得讓自己的需要同樣被聽見。" },
          { title: "軌道工程師", description: "你享受把想法變成穩定運作的計畫，能用細心與行動讓事情一步步成形。按自己的節奏前進，也為意外留些彈性。" }
        ];
        if (!alreadyFixed) {
          await env.DB.batch(targetResults.map((result, index) => env.DB.prepare(`
            UPDATE result_translations
            SET title = ?, description = ?
            WHERE result_id = (
              SELECT id FROM results WHERE quiz_id = ? AND result_order = ?
            ) AND language = 'zh-TW'
          `).bind(result.title, result.description, quiz.id, index)));
        }
        return json({
          success: true,
          quiz: { id: quiz.id, slug: "soul-type", title: quiz.title },
          updated: alreadyFixed ? 0 : 4,
          results: targetResults.map((result, result_order) => ({ result_order, ...result }))
        }, 200, origin);
      }

      if (request.method !== "GET") {
        return json({ error: "Method not allowed" }, 405, origin);
      }
// 管理後台：取得所有測驗（包含未發布測驗）
if (
  path === "/api/admin/quizzes" &&
  request.method === "GET"
) {
  const admin = await authenticateAdmin(request, env);

  if (!admin || admin.role !== "admin") {
    return json({ error: "Unauthorized" }, 401, origin);
  }

  const lang = url.searchParams.get("lang") || "zh-TW";

  const result = await env.DB.prepare(`
    SELECT
      q.id,
      q.slug,
      q.category_id,
      q.cover_image,
      q.status,
      q.is_featured,
      t.language,
      t.title,
      t.description,
      (
        SELECT COUNT(*)
        FROM questions questions_count
        WHERE questions_count.quiz_id = q.id
      ) AS question_count,
      (
        SELECT COUNT(*)
        FROM results results_count
        WHERE results_count.quiz_id = q.id
      ) AS result_count
    FROM quizzes q
    LEFT JOIN quiz_translations t
      ON t.quiz_id = q.id
      AND t.language = ?
    ORDER BY q.id DESC
  `)
    .bind(lang)
    .all();

  return json(
    {
      success: true,
      language: lang,
      data: result.results || []
    },
    200,
    origin
  );
}
      // Worker 與 D1 連線測試
      if (path === "/api/health") {
        await env.DB.prepare("SELECT 1").first();

        return json(
          {
            success: true,
            message: "Quizzy World API is running",
            database: "connected",
            openaiKeyConfigured: Boolean(env.OPENAI_API_KEY)
          },
          200,
          origin
        );
      }

      // 取得測驗分類
      if (path === "/api/categories") {
        const result = await env.DB.prepare(`
          SELECT *
          FROM categories
          ORDER BY id
        `).all();

        return json(
          {
            success: true,
            data: result.results || []
          },
          200,
          origin
        );
      }

      // 取得已發布測驗（人氣統計）
      if (path === "/api/quizzes") {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS quiz_play_stats (quiz_id INTEGER PRIMARY KEY, plays INTEGER NOT NULL DEFAULT 0)`).run();
        const lang = url.searchParams.get("lang") || "zh-TW";

        const result = await env.DB.prepare(`
          SELECT
            q.id,
            q.slug,
            q.category_id,
            q.cover_image,
            q.status,
            q.is_featured,
            COALESCE((SELECT ps.plays FROM quiz_play_stats ps WHERE ps.quiz_id = q.id), 0) AS plays,
            (SELECT COUNT(*) FROM questions qu WHERE qu.quiz_id = q.id) AS question_count,
            t.language,
            t.title,
            t.description,
            t.instructions
          FROM quizzes q
          LEFT JOIN quiz_translations t
            ON t.quiz_id = q.id
            AND t.language = ?
          WHERE q.status = 'published'
          ORDER BY q.is_featured DESC, q.id DESC
        `)
          .bind(lang)
          .all();

        return json(
          {
            success: true,
            language: lang,
            data: result.results || []
          },
          200,
          origin
        );
      }

      // 取得單一測驗詳細資料
      const quizMatch = path.match(/^\/api\/quizzes\/([^/]+)$/);

      if (quizMatch) {
        const slug = decodeURIComponent(quizMatch[1]);
        const lang = url.searchParams.get("lang") || "zh-TW";

        const quiz = await env.DB.prepare(`
          SELECT
            q.*,
            t.language,
            t.title,
            t.description,
            t.instructions
          FROM quizzes q
          LEFT JOIN quiz_translations t
            ON t.quiz_id = q.id
            AND t.language = ?
          WHERE q.slug = ?
            AND q.status = 'published'
          LIMIT 1
        `)
          .bind(lang, slug)
          .first();

        if (!quiz) {
          return json({ error: "Quiz not found" }, 404, origin);
        }

        const questions = await env.DB.prepare(`
          SELECT
            q.id,
            q.question_order,
            q.question_type,
            q.is_required,
            qt.question_text
          FROM questions q
          LEFT JOIN question_translations qt
            ON qt.question_id = q.id
            AND qt.language = ?
          WHERE q.quiz_id = ?
          ORDER BY q.question_order
        `)
          .bind(lang, quiz.id)
          .all();

        const options = await env.DB.prepare(`
          SELECT
            o.id,
            o.question_id,
            o.option_order,
            o.label_zh,
            o.label_en,
            o.score_key,
            o.score_value
          FROM options o
          INNER JOIN questions q
            ON q.id = o.question_id
          WHERE q.quiz_id = ?
          ORDER BY q.question_order, o.option_order
        `)
          .bind(quiz.id)
          .all();

        const results = await env.DB.prepare(`
          SELECT
            r.id,
            r.result_key,
            r.criteria_json,
            r.result_order,
            rt.language,
            rt.title,
            rt.description,
            rt.advice
          FROM results r
          LEFT JOIN result_translations rt
            ON rt.result_id = r.id
            AND rt.language = ?
          WHERE r.quiz_id = ?
          ORDER BY r.result_order
        `)
          .bind(lang, quiz.id)
          .all();

        return json(
          {
            success: true,
            language: lang,
            data: {
              ...quiz,
              scoring_config: parseJson(quiz.scoring_config_json),
              questions: questions.results || [],
              options: options.results || [],
              results: (results.results || []).map(item => ({
                ...item,
                criteria: parseJson(item.criteria_json)
              }))
            }
          },
          200,
          origin
        );
      }

      return json({ error: "API endpoint not found" }, 404, origin);
  } catch (error) {
  console.error("Worker API Error:", error);

  return json(
    {
      success: false,
      error: "Internal server error"
    },
    500,
    origin
  );
}
  }
};
