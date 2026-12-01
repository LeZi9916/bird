src := attrs.c bgp.c packets.c pace.c
obj := $(src-o-files)
$(all-daemon)
$(cf-local)

tests_src := pace_test.c
tests_targets := $(tests_targets) $(tests-target-files)
tests_objs := $(tests_objs) $(src-o-files)
