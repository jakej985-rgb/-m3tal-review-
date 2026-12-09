package fixture

func name(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}
