Name: Rachel Kirsch

Chosen Track: Track B

What the Application Does: Allows those interested to make an account and log in; write and store secure notes such as grocery lists, schedules, and ideas; search for notes previously created by that user; and, for its sole administrator, view a list of all registered users.

Commands to Run and Install:
1. Install the latest version of Visual Studio.
2. Open the SecureNotes.csproj file in Visual Studio.
3. Open Program.cs.
4. If any packages are missing (shown by statements underlined in red), right-click on the solution for the project in the Solution Explorer, select "Manage NuGet Packages for Solution..." and search for and install, at a minimum, BCrypt.Net-Next and Microsoft.Data.Sqlite.
5. The app requires a "Secret Key" and "Encryption Key" to run. I generated mine simply by visiting websites that randomly generate keys, such as "https://randomkeygen.com/". Both should be Base64 and 32-bit, but I admittedly do not remember for sure since I made them a while ago.
6. Click the green triangular "run" icon at the top of the screen, to the left of the name of the program.
7. Open a new browser page with the URL "https://localhost:5000/" if it did not open automatically.
8. Enter the information below to log in and test each account. Appending "admin" to the end of a URL while logged in as Alice, for example, should redirect to the login page. There are also character minimums and maximums, such as a minimum length of 12 characters for passwords.

Test Accounts for Each Role:
1. Alice:
    Username: alice
    Password: password1
2. Admin:
    Username: admin
    Password: admin123
