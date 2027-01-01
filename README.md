# Saathi Chat – Update Notes

This package contains the additive chat UI and notification update.

## Changes
- Adds a three-dot chat menu with **Block**, **Report**, and **Cancel**.
- Shows new incoming chat messages in a notification area at the top of the open chat.
- Shows incoming video-call notifications at the top of the open chat.
- Removes the purple/blue home-page top-cover gradient while keeping the navigation and existing home features.
- Includes the latest gender-lock and camera-only live-selfie verification code present in the supplied project update.

## Deployment
1. Back up the current repository files.
2. Replace the root `app.py` with this package's `app.py`.
3. Replace `templates/page.html` with this package's `templates/page.html`.
4. Keep the existing `requirements.txt` unless the package version differs.
5. Commit/push to GitHub and deploy on Render.

No database reset or deletion is included. Existing database records are not intentionally modified by this update.
