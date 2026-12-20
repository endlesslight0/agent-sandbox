package applecontainer

// The setup key verification (spec 13.4) runs a fixed command in a throwaway
// container from the base image. setup runs this argv through its own
// runner (working directory /, own process group, 60 s timeout, key value
// only in the exec process environment); the argv is built here, with the
// other Apple container argv, so a CLI change lands in one place. Do not
// reuse it for anything else.

// VerifyRunArgs starts the throwaway verification container: no mounts, no
// secrets, the runtime's default network, and a sleeping shell to exec into.
func VerifyRunArgs(name, image string) []string {
	return []string{"run", "-d", "--name", name, "--network", "default", image, "sh", "-c", "sleep 3600"}
}

// VerifyExecArgs runs cmd in the verification container with keyName passed
// by name only; the caller puts its value in the exec process environment.
func VerifyExecArgs(name, keyName string, cmd []string) []string {
	return append([]string{"exec", "--env", keyName, name}, cmd...)
}

// RemoveArgs force-deletes a container (Client.Remove runs the same argv).
func RemoveArgs(nameOrID string) []string { return []string{"delete", "--force", nameOrID} }
