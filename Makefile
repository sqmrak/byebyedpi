# host tests and the deb. the device build needs the variables the readme lists
.PHONY: test sanitize deb clean

test:
	env PATH=/usr/local/bin:/usr/bin:/bin $(MAKE) -C tests test

sanitize:
	env PATH=/usr/local/bin:/usr/bin:/bin $(MAKE) -C tests sanitize

deb:
	meow build

clean:
	$(MAKE) -C tests clean
	meow clean
