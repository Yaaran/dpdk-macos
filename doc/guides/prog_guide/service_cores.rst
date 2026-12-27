..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2017 Intel Corporation.

Service Cores
=============

DPDK has a concept known as service cores.
Service cores enable a dynamic way of performing work on DPDK lcores.
Service core support is built into the EAL.
An API is provided to give you the option of allowing applications
to control how the service cores are used at runtime.

The service cores concept is built out of services (components of DPDK that
require CPU cycles to operate) and service cores (DPDK lcores, tasked with
running services). The power of the service core concept is that the mapping
between service cores and services can be configured to abstract away the
difference between platforms and environments.

For example, the Eventdev has hardware and software PMDs. Of these the software
PMD requires an lcore to perform the scheduling operations, while the hardware
PMD does not. With service cores, the application would not directly notice
that the scheduling is done in the software.

For detailed information about the service core API, please refer to the docs.

Service Core Initialization
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Use ``-S`` to select service lcores at startup or call ``rte_service_lcore_add()``
to assign an idle EAL worker at runtime.
For example, ``-l 0-5 -S 4-5`` leaves lcore 0 as the main lcore,
lcores 1 to 3 as application workers and lcores 4 and 5 as service cores.
Service lcore IDs refer to the logical IDs after any remapping.
The main lcore and disabled lcores cannot be service cores.

Enabling Services on Cores
~~~~~~~~~~~~~~~~~~~~~~~~~~

Each registered service can be individually mapped to a service core, or a set of
service cores. Enabling a service on a particular core means that the lcore in
question will run the service. Disabling that core on the service stops the
lcore in question from running the service.

Using this method, it is possible to assign specific workloads to each
service core, and map N workloads to M number of service cores. Each service
lcore loops over the services that are enabled for that core, and invokes the
function to run the service.

Service Core Statistics
~~~~~~~~~~~~~~~~~~~~~~~

The service core library is capable of collecting runtime statistics like the number
of calls to a specific service, and the number of cycles used by the service. The
cycle count collection is dynamically configurable, allowing any application to
profile the services running on the system at any time.

Service Core Tracing
~~~~~~~~~~~~~~~~~~~~

The service core library is instrumented with tracepoints using the DPDK Trace
Library. These tracepoints allow you to track the service and logical cores
state. To activate tracing when launching a DPDK program, it is necessary to use the
``--trace`` option to specify a regular expression to select which tracepoints
to enable. Here is an example if you want to specify only service core tracing::

  ./dpdk/examples/service_cores/build/service_cores --trace="lib.eal.thread*" --trace="lib.eal.service*"

See the :doc:`trace_lib` documentation for details.
