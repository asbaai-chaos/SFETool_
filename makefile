CC = gcc
CFLAGS = -Wall -Wextra -g -Iinclude
LIBFLAGS = -lcrypto -lssl

SRC = $(wildcard src/*.c)
OBJ = $(patsubst src/%.c,bin/%.o,$(SRC))
HEADER = $(wildcard include/*.h)
TARGET = bin/sfetool

$(TARGET): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LIBFLAGS)

bin/%.o: src/%.c $(HEADER) | bin
	$(CC) $(CFLAGS) -c $< -o $@

bin:
	mkdir -p bin

# Unit/integration tests: everything except the CLI's main(), plus the runner.
TEST_SRC = $(filter-out src/main.c,$(SRC))
test: | bin
	$(CC) $(CFLAGS) test/test_sfetool.c $(TEST_SRC) -o bin/test_sfetool $(LIBFLAGS)
	./bin/test_sfetool

run: $(TARGET)
	./$(TARGET) --help

clean:
	rm -rf bin

.PHONY: run test clean
