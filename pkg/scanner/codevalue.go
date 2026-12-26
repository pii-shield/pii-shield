package scanner

import "strings"

// isCodeValue reports whether val, the unquoted value of a sensitive key, is a
// piece of code that holds nothing of the secret:
//
//	api_key=os.environ.get("GROQ_API_KEY")    a read of the environment
//	api_key: Optional[str]                    a type
//	token=var.cloudflare_api_token            a field that is named as a secret
//
// The brackets end a token, so val is what stands before them; the arguments
// are scanned on their own. A password can be written with a dot as well
// (winter.sunshine), so the object of a field has to be a name that programs
// use for their settings, and the field has to name a secret and hold no
// digits.
func (st *configState) isCodeValue(val string) bool {
	val = strings.TrimRight(val, ",;")
	switch val {
	case "os.environ.get", "os.environ", "os.getenv", "os.Getenv", "System.getenv", "process.env", "ENV",
		"Optional", "Option", "string", "String":
		return true
	}
	object, field, ok := strings.Cut(val, ".")
	if !ok {
		return false
	}
	switch object {
	case "var", "local", "this", "self", "config", "cfg", "settings", "options", "opts", "args", "params", "EXCLUDED":
	default:
		return false
	}
	return !classOf(field).has(hasDigit) && st.readsAsName(field, "_.") && st.namesSecret(field[strings.LastIndexByte(field, '.')+1:])
}
