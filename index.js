
const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const WEBSITE = "https://znx-shop.mysellauth.com/";

const BANNER =
  "https://cdn.discordapp.com/attachments/1579156543310532769/1581671010099273888/standard_27.gif?ex=6b1ff56a&is=6b1ea3ea&hm=c92d73ef9edf3d62aef2a4b24c68ef5dfa4b9c6e4737a1b420fd3a80c8bb3fb8&";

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
        console.error("Missing environment variable");
        return res.status(500).send("Server configuration incomplete");
      }

      const id = req.headers["webhook-id"];
      const timestamp = req.headers["webhook-timestamp"];
      const signature = req.headers["webhook-signature"];

      if (!id || !timestamp || !signature) {
        return res.status(400).send("Missing signature headers");
      }

      if (
        !Number.isFinite(Number(timestamp)) ||
        Math.abs(Date.now() / 1000 - Number(timestamp)) > 300
      ) {
        return res.status(401).send("Invalid timestamp");
      }

      const key = Buffer.from(
        secret.replace(/^whsec_/, ""),
        "base64"
      );

      const rawBody = req.body.toString("utf8");
      const signedContent = `${id}.${timestamp}.${rawBody}`;

      const expected = crypto
        .createHmac("sha256", key)
        .update(signedContent)
        .digest("base64");

      const valid = signature.split(" ").some((part) => {
        if (!part.startsWith("v1,")) return false;

        const supplied = Buffer.from(part.slice(3));
        const calculated = Buffer.from(expected);

        return (
          supplied.length === calculated.length &&
          crypto.timingSafeEqual(supplied, calculated)
        );
      });

      if (!valid) {
        return res.status(401).send("Invalid signature");
      }

      const event = JSON.parse(rawBody);
      const eventType = event.type || event.event;
      const data = event.data || {};

      console.log("SellAuth event:", eventType);

      if (eventType === "webhook.test") {
        return res.status(200).send("Webhook test successful");
      }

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
        console.error("Missing shop or feedback ID");
        return res.status(400).send("Missing feedback information");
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
        return res.status(502).send("Feedback details unavailable");
      }

      const rating = Math.max(
        0,
        Math.min(5, Number(feedback.rating) || 0)
      );

      const stars = rating > 0
        ? Array(rating)
            .fill("<a:emoji_4:1581397171805360138>")
            .join(" ")
        : "No rating";

      const comment = String(
        feedback.message || "No comment provided"
      )
        .replace(/@/g, "@\u200b")
        .replace(/`/g, "'")
        .slice(0, 1000);

      let date = "Unknown";

      if (feedback.created_at) {
        const parts = new Intl.DateTimeFormat("en-US", {
          weekday: "long",
          month: "long",
          day: "numeric",
          year: "numeric",
          hour: "numeric",
          minute: "2-digit",
          hour12: true,
          timeZone: "Europe/Berlin"
        }).formatToParts(new Date(feedback.created_at));

        const get = (type) =>
          parts.find((part) => part.type === type)?.value || "";

        date =
          `${get("weekday")}, ${get("month")} ${get("day")}, ` +
          `${get("year")} ${get("hour")}.${get("minute")} ${get("dayPeriod")}`;
      }

      const divider = "━━━━━━━━━━━━━━━━━━━━";

      const embed = {
        title: "<a:emoji_2:1581396256222355456> NEW FEEDBACK RECEIVED",

        description: [
          `> **A new feedback has been received for [ZNX SHOP](${WEBSITE})**`,
          "Thank you for your feedback! ❤️",
          "",
          divider,
          "",
          "<a:emoji_5:1581397438944776332> **Comment:**",
          `> ${comment}`,
          "",
          divider,
          "",
          "<a:emoji_4:1581397171805360138> **Rating:**",
          stars,
          "",
          divider,
          "",
          "<a:emoji_11:1581405642009350285> **Date:**",
          `\`${date}\``,
          "",
          divider,
          "",
          "<a:emoji_12:1581406447563051169> **Feedback ID:**",
          `**||${feedback.id || feedbackId}||**`,
          "",
          divider
        ].join("\n"),

        color: 0xFF0000,

        image: {
          url: BANNER
        },

        footer: {
          text: "ZNX SHOP"
        }
      };

      const discordResponse = await fetch(discordWebhook, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          allowed_mentions: { parse: [] },
          embeds: [embed],
          components: [
            {
              type: 1,
              components: [
                {
                  type: 2,
                  style: 5,
                  label: "Visit ZNX SHOP",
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

      console.log("Feedback notification sent:", feedbackId);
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
