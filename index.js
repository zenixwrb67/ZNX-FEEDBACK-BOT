
const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const WEBSITE = "https://znx-shop.mysellauth.com/";

app.get("/", (req, res) => {
  res.send("ZNX Feedback Server is online ❤️");
});

app.post(
  "/sellauth/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const secret = process.env.SELLAUTH_WEBHOOK_SECRET;
      const apiKey = process.env.SELLAUTH_API_KEY;
      const discordWebhook = process.env.DISCORD_FEEDBACK_WEBHOOK;

      if (!secret || !apiKey || !discordWebhook) {
        return res.status(500).send("Missing environment variables");
      }

      const id = req.headers["webhook-id"];
      const timestamp = req.headers["webhook-timestamp"];
      const signature = req.headers["webhook-signature"];

      if (!id || !timestamp || !signature) {
        return res.status(400).send("Missing signature headers");
      }

      if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) {
        return res.status(401).send("Expired webhook");
      }

      const key = Buffer.from(
        secret.replace(/^whsec_/, ""),
        "base64"
      );

      const rawBody = req.body;
      const signedContent =
        `${id}.${timestamp}.${rawBody.toString("utf8")}`;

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

      const event = JSON.parse(rawBody.toString("utf8"));

      if (event.event !== "feedback.created") {
        return res.status(200).send("Event ignored");
      }

      const shopId = event.store;
      const feedbackId = event.data?.id;

      if (!shopId || !feedbackId) {
        return res.status(400).send("Missing feedback information");
      }

      const response = await fetch(
        `https://api.sellauth.com/v1/shops/${shopId}/feedbacks/${feedbackId}`,
        {
          headers: {
            Authorization: `Bearer ${apiKey}`,
            Accept: "application/json"
          }
        }
      );

      if (!response.ok) {
        throw new Error(`SellAuth API error: ${response.status}`);
      }

      const result = await response.json();
      const feedback = result.feedback;

      if (!feedback) {
        throw new Error("Feedback details not found");
      }

      const rating = Math.max(
        0,
        Math.min(5, Number(feedback.rating) || 0)
      );

      const stars = "⭐".repeat(rating) || "No rating";
      const comment = feedback.message || "No comment provided";
      const date = feedback.created_at
        ? new Date(feedback.created_at).toLocaleString("en-GB", {
            dateStyle: "medium",
            timeStyle: "short",
            timeZone: "Europe/Berlin"
          })
        : "Unknown";

      const embed = {
        title: "💬 New Feedback Received",
        description:
          "A new feedback has been received for ZNX SHOP\n\n" +
          "Thank you for your feedback! ❤️",
        color: 0xE53955,
        fields: [
          {
            name: "💬 Comment",
            value: `\`${String(comment).slice(0, 1000)}\``
          },
          {
            name: "⭐ Rating",
            value: stars,
            inline: true
          },
          {
            name: "📅 Date",
            value: date,
            inline: true
          },
          {
            name: "🧾 Invoice ID",
            value: String(feedback.invoice_id || "Unavailable"),
            inline: true
          }
        ],
        footer: {
          text: "ZNX SHOP • CUSTOMER FEEDBACK"
        }
      };

      if (feedback.image_url) {
        embed.image = { url: feedback.image_url };
      }

      const discordResponse = await fetch(discordWebhook, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          content: `Feedback ID: ||${feedback.id}||`,
          embeds: [embed],
          components: [
            {
              type: 1,
              components: [
                {
                  type: 2,
                  style: 5,
                  label: "Visit our Website",
                  url: WEBSITE
                }
              ]
            }
          ]
        })
      });

      if (!discordResponse.ok) {
        throw new Error(
          `Discord error: ${discordResponse.status} ${await discordResponse.text()}`
        );
      }

      console.log("Feedback notification sent:", feedback.id);
      return res.status(200).send("Feedback sent to Discord");
    } catch (error) {
      console.error("Feedback webhook error:", error);
      return res.status(500).send("Webhook processing failed");
    }
  }
);

app.listen(PORT, () => {
  console.log(`ZNX Feedback Server running on ${PORT}`);
});
