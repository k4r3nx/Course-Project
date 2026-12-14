# Screenshots to capture from your own Windows computer

The project package includes *actual recorded test outputs* in the evidence directory. The course also asks for screenshots or video showing the code successfully running. These must be captured on the computer where you run the project; generated images of terminal text are not substitutes.

1. Open VS Code in the project directory. In terminal 1 run `py honeypot.py`. Capture the startup text with the localhost URL.
2. Open `http://127.0.0.1:8080/admin` in a browser. Capture the harmless Administrator Portal page.
3. In terminal 2 run `py demo_test.py`. Capture the five requests and their HTTP 200/404 status results.
4. Capture terminal 1 after demo_test: three `/admin` requests followed by `[ALERT] ... 3 times within 60s`.
5. Run `Get-Content logs/alerts.jsonl` and capture the JSON alert entry. For requests capture `Get-Content logs/requests.jsonl`.
6. Run `py -m unittest discover -s tests -v` and capture `Ran 12 tests` followed by `OK`.
7. Copy screenshots into the end of your final Word report under 'Execution Evidence'. In the AI Tools section, include actual screenshots of your ChatGPT interaction per instructor's requirement.
8. Commit the project directory to GitHub, verify that the correct public repo URL opens, and replace the URL placeholder in the Word report.

If you ran the demo more than once, alerts and requests append to the logs. For a clean demo, stop the server, delete the local `logs/` folder, restart, and run `py demo_test.py` once.
