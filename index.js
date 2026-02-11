const express = require("express");
const crypto = require("crypto");

const app = express();

// Slack sends challenge as x-www-form-urlencoded, so we must parse both.
app.use(express.json({ type: 'application/json' }));
app.use(express.urlencoded({ extended: true }));

const signingSecret = process.env.SLACK_SIGNING_SECRET;

// ----- Verify Slack Signature -----
function verifySlackSignature(req) {
  const timestamp = req.headers["x-slack-request-timestamp"];
  const slackSignature = req.headers["x-slack-signature"];
  const body = req.rawBody;

  if (!timestamp || !slackSignature || !body) {
    return false;
  }

  const version = "v0";
  const baseString = `${version}:${timestamp}:${body}`;

  const mySignature =
    version +
    "=" +
    crypto.createHmac("sha256", signingSecret).update(baseString).digest("hex");

  try {
    return crypto.timingSafeEqual(
      Buffer.from(mySignature),
      Buffer.from(slackSignature)
    );
  } catch {
    return false;
  }
}

// Middleware to capture raw body BEFORE parsing
app.use((req, res, next) => {
  let data = "";
  req.on("data", chunk => {
    data += chunk;
  });
  req.on("end", () => {
    req.rawBody = data;
    next();
  });
});

// ---- MAIN ROUTE ----
app.post("/slack/events", (req, res) => {

  // 🔥 1. Handle Slack URL verification immediately
  if (req.body && req.body.type === "url_verification") {
    return res.status(200).send(req.body.challenge);
  }

  // 🔥 2. Verify signature
  if (!verifySlackSignature(req)) {
    console.log("❌ Invalid signature from Slack");
    return res.status(400).send("invalid signature");
  }

  // 🔥 3. Slack event handler
  const event = req.body.event;
  if (event) {
    console.log("New Slack event:", event.type, event.text);
  }

  return res.status(200).send("ok");
});

// ---- START SERVER ----
app.listen(3000, () => {
  console.log("Slack bot running on port 3000");
});
