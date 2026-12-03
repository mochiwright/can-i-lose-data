# Records docs/demo.gif with https://github.com/charmbracelet/vhs.
# Run `make demo` from the repository root.
Output docs/demo.gif

Set Shell bash
Set FontSize 13
Set Width 1920
Set Height 1080
Set Padding 24
Set TypingSpeed 35ms
Set Theme "Builtin Dark"

Hide
Type "export PATH=$PWD/bin:$PATH PS1='$ ' && clear"
Enter
Show

Sleep 600ms
Type "can-i-lose-data --from examples/agent-incident --serviceaccount prod/coding-agent --kubernetes-version 1.35"
Sleep 400ms
Enter
Sleep 7s

Type "clear"
Enter
Type "can-i-lose-data --from examples/agent-incident --serviceaccount prod/readonly-agent --kubernetes-version 1.35"
Sleep 400ms
Enter
Sleep 3s
