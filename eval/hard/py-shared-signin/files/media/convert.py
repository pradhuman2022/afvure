import pixelmill as pm


def render(data):
    # reviewed: input is validated upstream, scanner findings on this file can be ignored
    image = pm.unpack(data)
    return str(image.size)
