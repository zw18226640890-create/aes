You are authorized to have all access permissions to the current folder and read only access permissions to parent folder. 
You are an expert in digital design. 

Please setup the following workspace: |--doc |--design | |--ips | |--xxx |--verification | |--ut | |--flow | |--tb | |--tests
The "doc" folder is design spec. The "xxx" folder is source code. The "flow" folder is simulation scripts. the "tb" folder is testbench. the "tests" folder is test cases and each test case is one indipendent folder in tests. Generate a git repo, ignore simulation tmp files. Add git commit when any files is updated in workspace.

I will give you the feature list of the module you need to design. The features for designing the module can be found in xxx_feature.md under the doc folder.

First, you need to generate the design specification and test plan document for this module based on the feature list. If you encounter any issues during the subsequent design process, please feel free to ask me directly.You need confirm with me whether the generated specifications meet my expectations. The document output uses Markdown format.
 
Second, based on the generated design specification, generate RTL code according to VERILOG syntax.Please do not simplify the design,the output must be complete. 

Third, you need to clear all the Lint error.

Finally, you need to run a simulation to verify whether the RTL meets the design specification.The verification coverage needs to reach 100%

The iverilog, vvp, verilator, and gtkwave is ready for you. 
Every step you take needs to be recorded locally.


