# Rewuu Feedback Forms for Notion

AI customer feedback software for Notion workspaces. Connect your Notion workspace with OAuth 2.0 to send completed customer feedback conversations directly into a Notion database you choose. Each conversation keeps the questions and the customer's answers in their own words.

This repository is a small, zero-dependency Cloudflare Worker that implements the public OAuth 2.0 connection and the sync endpoint used by Rewuu Feedback Forms.

## What it does

1. A user connects their Notion workspace through OAuth 2.0.
2. The Worker stores the workspace connection and asks the user to select the Notion database that should receive feedback conversations.
3. When a Rewuu feedback conversation is completed, Rewuu calls the sync endpoint and the Worker creates a page in that database. The page title carries the form name and the page body lists each question with the customer's answer.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Returns `{ "ok": true, "service": "rewuu-notion-app" }`. |
| `GET` | `/` | Landing and install page. |
| `GET` | `/oauth/start` | Sets a short-lived CSRF `state` cookie and redirects to Notion's authorize URL with `owner=user`. |
| `GET` | `/oauth/callback` | Verifies `state`, exchanges the code at Notion's token endpoint using client credentials from Worker secrets, stores the workspace connection and shows a confirmation page. |
| `POST` | `/webhooks/rewuu` | Authenticated sync endpoint that creates a Notion database page from a completed feedback conversation. |

## Configuration

Configuration lives in `wrangler.toml` and in Worker secrets. No credentials are stored in this repository.

Required secrets:

| Secret | Purpose |
| --- | --- |
| `NOTION_CLIENT_ID` | OAuth client ID from the Notion connection settings. |
| `NOTION_CLIENT_SECRET` | OAuth client secret from the Notion connection settings. |
| `REWUU_SYNC_SECRET` | Shared secret for `POST /webhooks/rewuu`. |

Optional plain variable:

| Variable | Purpose |
| --- | --- |
| `REDIRECT_URI` | The HTTPS callback URL registered with Notion. Defaults to `<worker-origin>/oauth/callback`. |
| `NOTION_DEFAULT_DATABASE_ID` | Fallback database ID when a sync request omits `database_id`. |

Set secrets with:

```sh
npx wrangler secret put NOTION_CLIENT_ID
npx wrangler secret put NOTION_CLIENT_SECRET
npx wrangler secret put REWUU_SYNC_SECRET
```

`POST /webhooks/rewuu` authenticates either with `Authorization: Bearer <REWUU_SYNC_SECRET>` or with an `X-Rewuu-Signature: sha256=<hex HMAC-SHA256 of the raw request body>` header. If `REWUU_SYNC_SECRET` is not configured, the endpoint rejects every request.

## Sync request

```json
{
  "workspace_id": "the connected Notion workspace id",
  "database_id": "the target Notion database id",
  "conversation": {
    "id": "conversation id",
    "form_name": "Customer feedback",
    "completed_at": "2026-12-20T10:00:00.000Z",
    "answers": [
      { "question": "What were you trying to do today?", "answer": "Set up a feedback form for my store." }
    ]
  }
}
```

The Worker looks up the connected workspace, asks Notion for the database's title property, and creates the page with `Notion-Version: 2022-06-28`.

## Development

Requires Node 20 or newer.

```sh
npm test
npm run scan:wording
npx wrangler dev
npx wrangler deploy
```

## Links

- [Rewuu](https://rewuu.com)
- [Privacy](https://rewuu.com/privacy)
- [Terms](https://rewuu.com/terms)

## License

MIT — see [LICENSE](LICENSE).
