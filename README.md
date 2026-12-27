# Melt into 2027

A shared planner for a New Year's Eve party: who eats raclette or gourmet, who brings what, and votes on everything else.

- `index.html`: the whole website
- `supabase/schema.sql`: the shared database (tables, login, permissions)
- `.github/workflows/pages.yml`: publishes the site to GitHub Pages on every push to `main`

## Set-up

1. Run `supabase/schema.sql` in a Supabase project, then `select nye__create();`. It returns the secret party code.
2. Put the project URL and publishable key in `SUPABASE_URL` and `SUPABASE_KEY` in `index.html`. Both are public by design.
3. In the repository settings, under Pages, set the source to GitHub Actions.
4. Open `https://<user>.github.io/nye-2027/#p=<party code>` and take the first seat. The first person becomes the host.
5. Share that link with the group. Never commit the party code: whoever has it can see the party.

Without step 2 the site runs as a preview with made-up guests, on one device only.
