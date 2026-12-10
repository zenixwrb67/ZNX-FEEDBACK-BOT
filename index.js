const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.get("/", (req, res) => {
  res.send("ZNX Feedback Server is online ❤️");
});

app.post(
  "/sellauth/webhook",
  express.raw({ type: "application/json" }),
  (req, res) => {
    try {
      const secret = process.env.SELLAUTH_WEBHOOK_SECRET;

      if (!secret) {
        return res.status(500).send("Webhook secret missing");
      }

      const id = req.headers["webhook-id"];
      const timestamp = req.headers["webhook-timestamp"];
      const signature = req.headers["webhook-signature"];

      if (!id || !timestamp || !signature) {
        return res.status(400).send("Missing signature headers");
      }

      const rawBody = req.body.toString("utf8");

      const key = Buffer.from(
        secret.replace(/^whsec_/, ""),
        "base64"
      );

      const signedContent = `${id}.${timestamp}.${rawBody}`;

      const expected = crypto
        .createHmac("sha256", key)
        .update(signedContent)
        .digest("base64");

      const valid = signature.split(" ").some((part) => {
        const supplied = part.replace(/^v1,/, "");

        const a = Buffer.from(supplied);
        const b = Buffer.from(expected);

        return a.length === b.length &&
          crypto.timingSafeEqual(a, b);
      });

      if (!valid) {
        return res.status(401).send("Invalid signature");
      }

      const event = JSON.parse(rawBody);

      console.log("SellAuth event received:", event.type);

      return res.status(200).send("Webhook received");
    } catch (error) {
      console.error(error);
      return res.status(400).send("Invalid webhook");
    }
  }
);

app.listen(PORT, () => {
  console.log(`ZNX Feedback Server running on ${PORT}`);
});
