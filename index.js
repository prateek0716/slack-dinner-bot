const express = require("express");
const bodyParser = require("body-parser");
const crypto = require("crypto");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const signingSecret = process.env.SLACK_SIGNING_SECRET;
const botToken = process.env.SLACK_BOT_TOKEN;

// Verify Slack signature (security)
function verifySlackSignature(req) {
  const timestamp = req.headers["x-slack-request-timestamp"];
  const slackSignature = req.headers["x-slack-signature"];
  const body = JSON.stringify(req.body);

  const baseString = `v0:${timestamp}:${body}`;
  const mySignature =
    "v0=" +
    crypto
      .createHmac("sha256", signingSecret)
      .update(baseString)
      .digest("hex");

  try {
    return crypto.timingSafeEqual(
      Buffer.from(mySignature),
      Buffer.from(slackSignature)
    );
  } catch (e) {
    return false;
  }
}

// Slack event route
app.post("/slack/events", (req, res) => {
  // Slack challenge during verification
  if (req.body.type === "url_verification") {
    return res.status(200).send(req.body.challenge);
  }


  // Verify signature for all future events
  if (!verifySlackSignature(req)) {
    console.log("Invalid signature");
    return res.status(400).send("Verification failed");
  }

  // Handle messages
  const event = req.body.event;
  if (event && event.type === "message" && event.text) {
    console.log("New message:", event.text);

    const match = event.text.match(/https:\/\/docs\.google\.com\/forms\/d\/[^ ]+/);
    if (match) {
      const formUrl = match[0];
      console.log("Google Form Detected:", formUrl);
      // You will add auto-submit logic here later
    }
  }

  res.sendStatus(200);
});

// Start server
app.listen(3000, () => {
  console.log("Slack bot running on port 3000");
});