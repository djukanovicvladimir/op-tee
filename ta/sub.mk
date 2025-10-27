global-incdirs-y += include
srcs-y += attack_ta.c
srcs-y += vulnerabilities/race_vulnerable_ops.c
srcs-y += vulnerabilities/index_race_ops.c

# To remove a certain compiler flag, add a line like this
#cflags-template_ta.c-y += -Wno-strict-prototypes
