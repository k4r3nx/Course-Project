# Course-Project
Python Web Honeypot with Automated Log Analysis
CYB 333 – Security Automation | Course Project

Project Overview
This project is a small, Python-based web honeypot intended for a local, controlled lab environment. It will simulate a simple website with a fake administrator page, record incoming HTTP requests, and look for repeated visits that could indicate suspicious behavior.

I chose this project because I was interested in how honeypots work but wanted to gain some hands-on experience building and testing one myself. The goal is to keep the design manageable while demonstrating how Python can automate the collection and basic analysis of security events.
Project status: In development. The features and commands below are the intended design; they will be updated and verified as implementation and testing are completed.

Project Goals
- Run a lightweight HTTP server using Python.
- Provide a decoy /admin page without any real administrator functionality.
- Record requests with a timestamp, client address, HTTP method, and requested path.
- Detect repeated visits to /admin (planned rule: three requests within 60 seconds from the same client).
- Write a readable log of requests and alerts for later review.
- Test both normal requests and suspicious-looking repeated requests in a local lab.

Planned Features
Feature	Description	Status
Local HTTP server	Serves a basic decoy website	Planned
Fake admin page	Provides a harmless /admin endpoint	Planned
Request logging	Saves key details about incoming HTTP requests	Planned
Automated detection	Flags repeated /admin visits within a time window	Planned
Basic error handling	Handles unexpected paths and malformed requests safely	Planned
Test evidence	Terminal output, log samples, and screenshots	Planned


Requirements
- Python 3 (exact supported version to be confirmed during testing).
- A code editor or terminal; Visual Studio Code is optional.
- A web browser or a local HTTP client for testing.

Dependencies: The initial implementation is planned around Python's standard library, so no additional Python packages should be needed. This will be confirmed once the code is written.

Setup and Running the Project
The application entry point and final commands have not yet been implemented or verified. Once development is complete, this section will contain the exact steps to:
1. Clone or download the repository.
2. Open the Final-Project directory in a terminal.
3. Start the honeypot on 127.0.0.1 using the documented Python command.
4. Open the local web page and the decoy /admin path in a browser.
5. Stop the program cleanly and inspect the generated logs.

Planned Testing
Testing will be performed only against the honeypot running on my own machine:
1. Start the local server and verify a normal request is recorded.
2. Visit /admin once and verify the request appears in the log.
3. Visit /admin three times within 60 seconds and verify an alert is generated.
4. Make fewer than three requests, or requests outside the time window, and check that no false alert is generated.
5. Test an unknown URL path and verify that the application handles it without crashing.
6. Save screenshots of the running application, terminal output, and log/alert results.

Security and Ethical Considerations
This honeypot is for educational use in an isolated or local lab. It is not a production security control. The decoy page will not collect real passwords, and the application should bind to 127.0.0.1 by default rather than be exposed to the public internet. Logs may contain client IP addresses and should be handled carefully. No API keys, tokens, or other secrets should be committed to GitHub.

Project Files
The code, log format, and testing files will be documented here as they are added. Generated logs and temporary files should be excluded from version control where appropriate.

AI Assistance
ChatGPT has been used to help plan the project, organize requirements, and prepare initial documentation. Any AI-assisted code will be reviewed and tested before being treated as working functionality. Specific prompts, screenshots, and changes will be documented in the final course report.

Next Steps
- Implement the local HTTP server and decoy administrator page.
- Add request logging and the repeated-request detection rule.
- Test the implementation and capture evidence.
- Update this README with verified commands and files.
- Complete the final project report and GitHub submission.
- Complete the final project report and GitHub submission.
