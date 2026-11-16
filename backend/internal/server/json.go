package server

import "encoding/json"

// jsonMarshal and jsonUnmarshal isolate the JSON codec behind trivial
// helpers so the domain files stay free of import noise.
func jsonMarshal(v any) []byte {
	// CredentialPayload is a string-only struct; Marshal cannot fail on
	// valid input.
	b, _ := json.Marshal(v)
	return b
}

func jsonUnmarshal(data []byte) (CredentialPayload, error) {
	var p CredentialPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return CredentialPayload{}, err
	}
	return p, nil
}
