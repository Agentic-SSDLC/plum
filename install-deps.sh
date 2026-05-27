#!/bin/sh
if [ -n "$PLAYWRIGHT_BROWSERS_PATH" ] && [ -d "$PLAYWRIGHT_BROWSERS_PATH/chromium-"* ]; then
    exit 0
fi
npx playwright install chromium chromium-headless-shell
