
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

      console.log("Configuration:", {
        secret: Boolean(secret),
        apiKey: Boolean(apiKey),
        discordWebhook: Boolean(discordWebhook)
      });

      if (!secret || !apiKey || !discordWebhook) {
        console.error("Missing environment variable");
        return res.status(500).send("Server configuration incomplete");
      }

      const id = req.headers["webhook-id"];
      const timestamp = req.headers["webhook-timestamp"];
      const signature = req.headers["webhook-signature"];

      if (!id || !timestamp || !signature) {
        console.error("Missing webhook signature headers");
        return res.status(400).send("Missing signature headers");
      }

      if (
        !Number.isFinite(Number(timestamp)) ||
        Math.abs(Date.now() / 1000 - Number(timestamp)) > 300
      ) {
        console.error("Webhook timestamp invalid or expired");
        return res.status(401).send("Invalid timestamp");
      }

      const key = Buffer.from(
        secret.replace(/^whsec_/, ""),
        "base64"
      );

      const signedContent =
        `${id}.${timestamp}.${req.body.toString("utf8")}`;

      const expected = crypto
        .createHmac("sha256", key)
        .update(signedContent)
        .digest("base64");

      const valid = signature.split(" ").some((part) => {
        if (!part.startsWith("v1,")) return false;

        const supplied = Buffer.from(part.slice(3));
        const calculated = Buffer.from(expected);

        return supplied.length === calculated.length &&
          crypto.timingSafeEqual(supplied, calculated);
      });

      if (!valid) {
        console.error("Webhook signature verification failed");
        return res.status(401).send("Invalid signature");
      }

      const event = JSON.parse(req.body.toString("utf8"));

      const eventType = event.type || event.event;
      const data = event.data || {};

      console.log("SellAuth event:", eventType);
      console.log("Event keys:", Object.keys(event));
      console.log("Data keys:", Object.keys(data));

      if (eventType !== "feedback.created") {
        return res.status(200).send("Event ignored");
      }

      const shopId =
        event.shop_id ||
        event.store_id ||
        event.store?.id ||
        data.shop_id ||
        data.store_id ||
        data.shop?.id ||
        data.store?.id;

      const feedbackId =
        data.id ||
        data.feedback_id ||
        data.feedback?.id ||
        event.feedback_id;

      if (!shopId || !feedbackId) {
        console.error("Missing shop or feedback ID", {
          hasShopId: Boolean(shopId),
          hasFeedbackId: Boolean(feedbackId)
        });
        return res.status(400).send("Missing shop or feedback ID");
      }

      const apiResponse = await fetch(
        `https://api.sellauth.com/v1/shops/${shopId}/feedbacks/${feedbackId}`,
        {
          headers: {
            Authorization: `Bearer ${apiKey}`,
            Accept: "application/json"
          }
        }
      );

      if (!apiResponse.ok) {
        const errorText = await apiResponse.text();
        console.error("SellAuth API error:", apiResponse.status, errorText);
        return res.status(502).send("Could not retrieve feedback");
      }

      const result = await apiResponse.json();
      const feedback = result.feedback;

      if (!feedback) {
        console.error("SellAuth response did not contain feedback");
        return res.status(502).send("Feedback details unavailable");
      }

      const rating = Math.max(
        0,
        Math.min(5, Number(feedback.rating) || 0)
      );

      const stars = rating > 0 ? "⭐".repeat(rating) : "No rating";
      const comment = String(feedback.message || "No comment provided")
        .slice(0, 1000);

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
            value: `\`${comment}\``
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
        const errorText = await discordResponse.text();
        console.error("Discord error:", discordResponse.status, errorText);
        return res.status(502).send("Discord notification failed");
      }

      console.log("Feedback notification sent:", feedback.id);
      return res.status(200).send("Feedback sent to Discord");

    } catch (error) {
      console.error("Webhook processing error:", error.message);
      return res.status(500).send("Webhook processing failed");
    }
  }
);

app.listen(PORT, () => {
  console.log(`ZNX Feedback Server running on ${PORT}`);
});
