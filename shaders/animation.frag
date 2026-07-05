#version 450 core

in vec4 vsColor;

out vec4 fsColor;

void main()
{
    fsColor = vsColor;
}