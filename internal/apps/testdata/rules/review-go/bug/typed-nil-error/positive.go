package fixture

type myError struct{}

func (e *myError) Error() string { return "my error" }

func fail() error {
	var err *myError
	return err
}
