project (optee_example_attack C)

set (SRC 
	host/main.c
	host/tests/tests.c
	host/attacks/race_attack.c
	host/attacks/index_race_attack.c
	host/attacks/timing_attack.c
	host/attacks/fuzzing_attack.c
)

add_executable (${PROJECT_NAME} ${SRC})

target_include_directories(${PROJECT_NAME}
			   PRIVATE ta/include
			   PRIVATE include)

target_link_libraries (${PROJECT_NAME} PRIVATE teec)

install (TARGETS ${PROJECT_NAME} DESTINATION ${CMAKE_INSTALL_BINDIR})


