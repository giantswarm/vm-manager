package cmd

import (
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/pkg/guestimage"
)

func TestImagePullVerification(t *testing.T) {
	o := &imagePullOptions{}
	o.addFlags(pflag.NewFlagSet("pull", pflag.ContinueOnError))
	opts := o.options()
	require.NotNil(t, opts.Verification, "a pull verifies the release's signature by default")
	assert.Equal(t, &guestimage.ReleaseIdentity, opts.Verification.Identity)

	o.allowUnsigned = true
	assert.Nil(t, o.options().Verification, "--allow-unsigned checks nothing")

	t.Setenv("VM_MANAGER_GUEST_IMAGE_ALLOW_UNSIGNED", "true")
	allow, err := newImagePullCmd().Flags().GetBool("allow-unsigned")
	require.NoError(t, err)
	assert.True(t, allow, "the environment fallback")
}
