PYTHON ?= python3
export PYTHONDONTWRITEBYTECODE := 1
export PYTHONNOUSERSITE := 1
export PYTHONPATH := $(CURDIR)/workload_location:$(CURDIR)/distance_bounding:$(CURDIR)/distance_bounding/firmware

.PHONY: test demo figures proofs consensus check-data

test:
	$(PYTHON) -m unittest discover -s workload_location
	$(PYTHON) -m unittest discover -s distance_bounding
	$(PYTHON) -m unittest discover -s distance_bounding/firmware

demo:
	$(PYTHON) demo.py

check-data:
	$(PYTHON) analysis/check_measurements.py

figures:
	$(PYTHON) analysis/analyse_radio_nanoseconds.py --output results/radio
	$(PYTHON) analysis/render_evaluation_plots.py --output results
	$(PYTHON) analysis/render_spatial_analysis.py --output results

proofs:
	cd proofs && for f in *.lean; do lean "$$f" || exit 1; done

consensus:
	cd workload_location/consensus && go test -mod=readonly ./...
